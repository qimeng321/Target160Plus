import PhotosUI
import Security
import SwiftUI
import UIKit
import UniformTypeIdentifiers

typealias Obj = [String: Any]
func str(_ o: Obj, _ k: String) -> String { o[k] as? String ?? "" }
func arr(_ o: Obj, _ k: String) -> [Obj] { o[k] as? [Obj] ?? [] }
func num(_ o: Obj, _ k: String) -> Int { (o[k] as? NSNumber)?.intValue ?? 0 }
func parseISO(_ value: String) -> Date? {
  let f = ISO8601DateFormatter()
  f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
  return f.date(from: value) ?? ISO8601DateFormatter().date(from: value)
}
func json(_ o: Any) throws -> Data {
  try JSONSerialization.data(withJSONObject: o, options: [.prettyPrinted, .sortedKeys])
}
struct AppError: LocalizedError {
  let message: String
  var errorDescription: String? { message }
}
@MainActor final class Study: ObservableObject {
  @AppStorage("serverURL") var serverURL = ""
  @Published var password = ""
  @Published var day = ""
  @Published var version = ""
  @Published var notice = ""
  @Published var busy = false
  @Published var report: Obj = [:]
  @Published var questions: [Obj] = []
  @Published var reviews: [Obj] = []
  @Published var meta: Obj = [:]
  @Published var drafts: [Obj] = []
  @Published var connected = false
  var records: Obj { report["records"] as? Obj ?? [:] }
  var summary: Obj { report["summary"] as? Obj ?? [:] }
  var tasks: [Obj] { arr(records, "plan").flatMap { arr($0, "tasks") } }
  var modules: [String] {
    meta["modules"] as? [String] ?? ["政治理论", "常识判断", "言语理解", "数量关系", "判断推理", "资料分析", "申论"]
  }
  var reasons: [String] { meta["reasons"] as? [String] ?? ["完全不会", "计算错误", "审题错误", "时间不足"] }
  var active: Obj? { arr(records, "session").first { $0["active"] as? Bool == true } }
  func keychain(_ value: String? = nil) -> String {
    let q: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "Target160Plus",
      kSecAttrAccount as String: serverURL,
    ]
    if let value {
      SecItemDelete(q as CFDictionary)
      var a = q
      a[kSecValueData as String] = Data(value.utf8)
      a[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      SecItemAdd(a as CFDictionary, nil)
      return value
    }
    var a = q
    a[kSecReturnData as String] = true
    var item: CFTypeRef?
    guard SecItemCopyMatching(a as CFDictionary, &item) == errSecSuccess, let d = item as? Data
    else { return "" }
    return String(decoding: d, as: UTF8.self)
  }
  func call(_ route: String, _ body: Obj? = nil) async throws -> Any {
    let base = serverURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    guard let url = URL(string: base + route), url.scheme == "https", url.host != nil,
      url.user == nil, url.password == nil
    else { throw AppError(message: "请配置有效 HTTPS 地址") }
    var r = URLRequest(url: url)
    r.timeoutInterval = 110
    r.setValue(
      "Basic " + Data("study:\(password)".utf8).base64EncodedString(),
      forHTTPHeaderField: "Authorization")
    if let body {
      r.httpMethod = "POST"
      r.setValue("application/json", forHTTPHeaderField: "Content-Type")
      r.httpBody = try json(body)
    }
    let (d, res) = try await URLSession.shared.data(for: r)
    let v = try JSONSerialization.jsonObject(with: d)
    guard (res as? HTTPURLResponse)?.statusCode == 200 else {
      throw AppError(message: (v as? Obj)?["error"] as? String ?? "请求失败")
    }
    return v
  }
  func refresh() async throws {
    meta = try await call("/api/meta") as? Obj ?? [:]
    day = str(meta, "day")
    version = str(meta, "version")
    report = try await call("/api/report?start=\(day)&end=\(day)") as? Obj ?? [:]
    questions = try await call("/api/records?kind=question") as? [Obj] ?? []
    reviews = try await call("/api/records?kind=review") as? [Obj] ?? []
    connected = true
  }
  func work(_ action: @escaping () async throws -> Void) {
    guard !busy else { return }
    busy = true
    Task {
      defer { busy = false }
      do { try await action() } catch { notice = error.localizedDescription }
    }
  }
  func post(_ route: String, _ payload: Obj) {
    work {
      _ = try await self.call(route, payload)
      try await self.refresh()
    }
  }
  func connect() {
    work {
      try await self.refresh()
      _ = self.keychain(self.password)
      self.notice = "连接成功"
    }
  }
  func importFile(_ url: URL) {
    work {
      let access = url.startAccessingSecurityScopedResource()
      defer { if access { url.stopAccessingSecurityScopedResource() } }
      let d = try Data(contentsOf: url)
      guard d.count < 30_000_000, let p = try JSONSerialization.jsonObject(with: d) as? Obj else {
        throw AppError(message: "文件格式不正确")
      }
      _ = try await self.call("/api/import", p)
      try await self.refresh()
      self.notice = "导入成功"
    }
  }
  func export(_ route: String, _ name: String, completion: @escaping (URL) -> Void) {
    work {
      let data = try await self.call(route)
      let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
      let u = folder.appendingPathComponent(name)
      try json(data).write(to: u, options: .atomic)
      completion(u)
    }
  }
  func recognize(_ data: [Data]) {
    work {
      let images = try data.map { d -> String in
        guard let im = UIImage(data: d), let jpeg = im.jpegData(compressionQuality: 0.65),
          jpeg.count < 5_000_000
        else { throw AppError(message: "图片太大或无效") }
        return "data:image/jpeg;base64," + jpeg.base64EncodedString()
      }
      let response = try await self.call("/api/recognize", ["images": images]) as? Obj ?? [:]
      self.drafts.append(contentsOf: arr(response, "questions"))
      self.notice = "识别完成，待确认 \(self.drafts.count) 道"
    }
  }
}
@main struct Target160PlusApp: App {
  @StateObject var s = Study()
  var body: some Scene { WindowGroup { Root().environmentObject(s) } }
}
struct Root: View {
  @EnvironmentObject var s: Study
  @State var tab = 0
  var body: some View {
    TabView(selection: $tab) {
      NavigationStack { Today() }.tabItem { Label("今日", systemImage: "house") }.tag(0)
      NavigationStack { Learning() }.tabItem { Label("学习", systemImage: "book") }.tag(1)
      NavigationStack { Wrong() }.tabItem { Label("错题", systemImage: "checkmark.rectangle") }.tag(2)
      NavigationStack { Analytics() }.tabItem { Label("分析", systemImage: "chart.bar.xaxis") }.tag(3)
      NavigationStack { Settings() }.tabItem { Label("我的", systemImage: "person.crop.circle") }.tag(
        4)
    }.tint(.blue).overlay(alignment: .top) {
      if s.busy { ProgressView().padding(12).background(.regularMaterial, in: Capsule()) }
    }.alert(
      "目标160+", isPresented: Binding(get: { !s.notice.isEmpty }, set: { if !$0 { s.notice = "" } })
    ) {
      Button("确定", role: .cancel) { s.notice = "" }
    } message: {
      Text(s.notice)
    }.task {
      if !s.serverURL.isEmpty {
        s.password = s.keychain()
        if !s.password.isEmpty { s.work { try await s.refresh() } } else { tab = 4 }
      } else {
        tab = 4
      }
    }
  }
}
struct Panel<Content: View>: View {
  let content: Content
  init(@ViewBuilder content: () -> Content) { self.content = content() }
  var body: some View {
    VStack(alignment: .leading, spacing: 12) { content }.padding(16).frame(
      maxWidth: .infinity, alignment: .leading
    ).background(
      Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
  }
}
struct Metric: View {
  let label: String, value: String
  var body: some View {
    VStack(alignment: .leading, spacing: 5) {
      Text(label).font(.caption).foregroundStyle(.secondary)
      Text(value).font(.title2.bold()).monospacedDigit()
    }.frame(maxWidth: .infinity, alignment: .leading)
  }
}
struct Today: View {
  @EnvironmentObject var s: Study
  @State var importer = false
  var body: some View {
    ScrollView {
      VStack(spacing: 14) {
        Text("2027河南省考 · 今日计划").foregroundStyle(.secondary).frame(
          maxWidth: .infinity, alignment: .leading)
        Panel {
          HStack {
            Metric(label: "有效学习", value: "\(num(s.summary,"minutes")) 分")
            Metric(label: "任务完成", value: "\(num(s.summary,"completed"))/\(num(s.summary,"tasks"))")
            Metric(label: "目标", value: "160+")
          }
          ProgressView(
            value: Double(num(s.summary, "completed")),
            total: Double(max(1, num(s.summary, "tasks"))))
        }
        Panel {
          HStack {
            ForEach(["wake", "end"], id: \.self) { e in
              Button {
                s.post("/api/check", ["event": e, "day": s.day])
              } label: {
                VStack {
                  Image(systemName: e == "wake" ? "sunrise" : "flag.checkered").font(.title2)
                  Text(e == "wake" ? "起床打卡" : "结束打卡")
                  Text(arr(s.records, "check").contains { str($0, "event") == e } ? "已打卡" : "未打卡")
                    .font(.caption)
                }
              }.buttonStyle(.bordered).frame(maxWidth: .infinity)
            }
          }
        }
        Panel {
          HStack {
            Text("今日任务").font(.headline)
            Spacer()
            Button {
              importer = true
            } label: {
              Label("导入计划", systemImage: "square.and.arrow.down")
            }
          }
          if s.tasks.isEmpty { Text("暂无计划，请导入 ChatGPT 生成的 JSON 文件").foregroundStyle(.secondary) }
          ForEach(s.tasks.indices, id: \.self) { i in
            let t = s.tasks[i]
            Button {
              s.post(
                "/api/task",
                ["day": s.day, "id": str(t, "id"), "done": !(t["done"] as? Bool ?? false)])
            } label: {
              HStack {
                Image(systemName: t["done"] as? Bool == true ? "checkmark.circle.fill" : "circle")
                  .foregroundStyle(.blue)
                VStack(alignment: .leading) {
                  Text(str(t, "title")).foregroundStyle(.primary)
                  Text(
                    (str(t, "start").isEmpty ? str(t, "time") : str(t, "start")) + " "
                      + (str(t, "description").isEmpty ? str(t, "target") : str(t, "description"))
                  ).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
              }
            }.buttonStyle(.plain)
            Divider()
          }
        }
      }.padding().background(Color(uiColor: .systemGroupedBackground))
    }.navigationTitle("目标160+").refreshable { try? await s.refresh() }.fileImporter(
      isPresented: $importer, allowedContentTypes: [.json]
    ) { if case .success(let u) = $0 { s.importFile(u) } }
  }
}
struct Learning: View {
  @EnvironmentObject var s: Study
  @State var subject = "资料分析"
  @State var total = ""
  @State var correct = ""
  @State var minutes = ""
  @State var mockXC = ""
  @State var mockSL = ""
  @State var note = ""
  @State var noteKind = "note"
  var body: some View {
    ScrollView {
      VStack(spacing: 14) {
        Panel {
          Text("专注计时").font(.headline)
          Picker("科目", selection: $subject) { ForEach(s.modules, id: \.self) { Text($0) } }
          if let a = s.active {
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
              let started =
                parseISO(str(a, "resumed").isEmpty ? str(a, "started") : str(a, "resumed"))
                ?? ctx.date
              let elapsed =
                num(a, "accumulated_ms") / 1000
                + ((a["paused"] as? Bool == true)
                  ? 0 : max(0, Int(ctx.date.timeIntervalSince(started))))
              Text(
                String(format: "%02d:%02d:%02d", elapsed / 3600, elapsed / 60 % 60, elapsed % 60)
              ).font(.largeTitle.bold()).monospacedDigit()
            }
          } else {
            Text("00:00:00").font(.largeTitle.bold())
          }
          HStack {
            Button("开始") { s.post("/api/timer", ["action": "start", "subject": subject]) }.disabled(
              s.active != nil)
            Button(s.active?["paused"] as? Bool == true ? "继续" : "暂停") {
              s.post(
                "/api/timer", ["action": s.active?["paused"] as? Bool == true ? "resume" : "pause"])
            }.disabled(s.active == nil)
            Button("结束") { s.post("/api/timer", ["action": "stop"]) }.disabled(s.active == nil)
          }.buttonStyle(.borderedProminent)
        }
        Panel {
          Text("纸质刷题记录").font(.headline)
          TextField("题量", text: $total).keyboardType(.numberPad)
          TextField("正确数", text: $correct).keyboardType(.numberPad)
          TextField("用时（分钟）", text: $minutes).keyboardType(.numberPad)
          Button("保存记录") {
            guard let t = Int(total), let c = Int(correct), let m = Int(minutes), m >= 0 else {
              s.notice = "请填写有效数字"
              return
            }
            s.post(
              "/api/record",
              [
                "kind": "paper",
                "payload": [
                  "day": s.day, "module": subject, "total": t, "correct": c, "minutes": m,
                ],
              ])
          }.buttonStyle(.borderedProminent)
        }
        Panel {
          Text("模考成绩").font(.headline)
          TextField("行测", text: $mockXC).keyboardType(.decimalPad)
          TextField("申论", text: $mockSL).keyboardType(.decimalPad)
          Button("保存模考") {
            guard let x = Double(mockXC), let y = Double(mockSL), (0...100).contains(x),
              (0...100).contains(y)
            else {
              s.notice = "分数需在0—100之间"
              return
            }
            s.post(
              "/api/record",
              [
                "kind": "mock",
                "payload": ["day": s.day, "xingce": x, "shenlun": y, "total": x + y],
              ])
          }
        }
        Panel {
          Text("笔记 / 疑问 / 申论").font(.headline)
          Picker("类型", selection: $noteKind) {
            Text("课堂笔记或疑问").tag("note")
            Text("申论作答").tag("essay")
          }
          TextEditor(text: $note).frame(minHeight: 100)
          Button("保存") {
            s.post(
              "/api/record",
              ["kind": noteKind, "payload": ["day": s.day, "module": subject, "text": note]])
          }.disabled(note.isEmpty)
        }
      }.padding()
    }.background(Color(uiColor: .systemGroupedBackground)).navigationTitle("学习")
  }
}
struct Wrong: View {
  @EnvironmentObject var s: Study
  @State var photos: [PhotosPickerItem] = []
  @State var search = ""
  @State var filter = "全部"
  @State var camera = false
  @State var manual = false
  var visible: [Obj] {
    s.questions.filter {
      (filter == "全部" || str($0, "module") == filter)
        && (search.isEmpty || str($0, "stem").contains(search) || str($0, "topic").contains(search))
    }
  }
  var body: some View {
    List {
      Section {
        PhotosPicker(selection: $photos, maxSelectionCount: 5, matching: .images) {
          Label("批量相册识题", systemImage: "photo.on.rectangle")
        }.onChange(of: photos) { p in
          Task {
            var data: [Data] = []
            for i in p {
              if let d = try? await i.loadTransferable(type: Data.self) { data.append(d) }
            }
            if !data.isEmpty { s.recognize(data) }
            photos = []
          }
        }
        Button {
          if UIImagePickerController.isSourceTypeAvailable(.camera) {
            camera = true
          } else {
            s.notice = "当前设备无相机"
          }
        } label: {
          Label("拍照识题", systemImage: "camera")
        }
        Button("手动录题") { manual = true }
        if !s.drafts.isEmpty {
          NavigationLink("待确认错题（\(s.drafts.count)）") {
            List {
              ForEach(s.drafts.indices, id: \.self) { i in
                NavigationLink(str(s.drafts[i], "stem")) {
                  Confirm(initial: s.drafts[i], draftIndex: i)
                }
              }
            }.navigationTitle("待确认")
          }
        }
      }
      Section("正式错题库") {
        Picker("模块", selection: $filter) { ForEach(["全部"] + s.modules, id: \.self) { Text($0) } }
        ForEach(visible.indices, id: \.self) { i in
          let q = visible[i]
          NavigationLink {
            Detail(q: q)
          } label: {
            VStack(alignment: .leading) {
              Text(str(q, "stem")).lineLimit(2)
              Text(str(q, "module") + " · " + str(q, "topic")).font(.caption).foregroundStyle(
                .secondary)
            }
          }
        }
      }
    }.searchable(text: $search).navigationTitle("错题").sheet(isPresented: $camera) {
      Camera { d in
        camera = false
        if let d { s.recognize([d]) }
      }
    }.sheet(isPresented: $manual) {
      NavigationStack { Confirm(initial: ["module": s.modules.first ?? "常识判断", "day": s.day]) }
    }
  }
}
struct Camera: UIViewControllerRepresentable {
  let completion: (Data?) -> Void
  func makeCoordinator() -> Coordinator { Coordinator(completion) }
  func makeUIViewController(context: Context) -> UIImagePickerController {
    let c = UIImagePickerController()
    c.sourceType = .camera
    c.delegate = context.coordinator
    return c
  }
  func updateUIViewController(_ c: UIImagePickerController, context: Context) {}
  final class Coordinator: NSObject, UIImagePickerControllerDelegate, UINavigationControllerDelegate
  {
    let completion: (Data?) -> Void
    init(_ c: @escaping (Data?) -> Void) { completion = c }
    func imagePickerControllerDidCancel(_ picker: UIImagePickerController) { completion(nil) }
    func imagePickerController(
      _ picker: UIImagePickerController,
      didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]
    ) { completion((info[.originalImage] as? UIImage)?.jpegData(compressionQuality: 0.8)) }
  }
}
struct Confirm: View {
  @EnvironmentObject var s: Study
  @Environment(\.dismiss) var dismiss
  let initial: Obj
  var draftIndex: Int? = nil
  @State var stem = ""
  @State var opts = ""
  @State var module = ""
  @State var topic = ""
  @State var mine = ""
  @State var reference = ""
  @State var source = ""
  @State var mastery = "不太会"
  @State var reasonSet = Set<String>()
  @State var verified = false
  @State var figure = false
  var body: some View {
    Form {
      Section("题目及选项") {
        TextEditor(text: $stem).frame(minHeight: 120)
        TextEditor(text: $opts).frame(minHeight: 80)
      }
      Section("模块分类") {
        Picker("模块", selection: $module) { ForEach(s.modules, id: \.self) { Text($0) } }
        TextField("细分知识点", text: $topic)
      }
      Section("答案") {
        Picker("我的答案", selection: $mine) {
          ForEach(["", "A", "B", "C", "D", "E", "F", "未作答"], id: \.self) {
            Text($0.isEmpty ? "未知" : $0)
          }
        }
        Picker("参考答案", selection: $reference) {
          ForEach(["", "A", "B", "C", "D", "E", "F", "未知"], id: \.self) {
            Text($0.isEmpty ? "未知" : $0)
          }
        }
        Picker("来源", selection: $source) {
          ForEach(["", "华图参考答案", "真题库", "老师确认", "手动录入", "AI推理", "图片识别（待核实）"], id: \.self) {
            Text($0.isEmpty ? "未知" : $0)
          }
        }
        Toggle("人工已核实", isOn: $verified)
      }
      Section("错误原因 · 多选") {
        ForEach(s.reasons, id: \.self) { r in
          Toggle(
            r,
            isOn: Binding(
              get: { reasonSet.contains(r) },
              set: { if $0 { reasonSet.insert(r) } else { reasonSet.remove(r) } }))
        }
      }
      Section("掌握程度") {
        Picker("掌握程度", selection: $mastery) {
          ForEach(["完全不会", "不太会", "基本掌握", "熟练掌握"], id: \.self) { Text($0) }
        }
        if initial["needs_figure"] as? Bool == true { Toggle("已完整转写必要图形和材料", isOn: $figure) }
      }
      Button("确认入库") {
        s.work {
          var p = initial
          p["stem"] = stem
          p["options"] = opts.split(separator: "\n").map(String.init)
          p["module"] = module
          p["topic"] = topic
          p["my_answer"] = mine
          p["reference"] = reference
          p["reference_source"] = source
          p["reference_verified"] = verified
          p["mastery"] = mastery
          p["reasons"] = Array(reasonSet)
          p["figure_confirmed"] = figure
          _ = try await s.call("/api/question", p)
          if let i = draftIndex, s.drafts.indices.contains(i) { s.drafts.remove(at: i) }
          try await s.refresh()
          dismiss()
        }
      }.disabled(stem.isEmpty)
    }.navigationTitle("错题确认入库").onAppear {
      stem = str(initial, "stem")
      opts = (initial["options"] as? [String] ?? []).joined(separator: "\n")
      module = str(initial, "module")
      topic = str(initial, "topic")
      mine = str(initial, "my_answer")
      reference = str(initial, "reference")
      source = str(initial, "reference_source")
      verified = initial["reference_verified"] as? Bool ?? false
      figure = initial["figure_confirmed"] as? Bool ?? false
      mastery = str(initial, "mastery").isEmpty ? "不太会" : str(initial, "mastery")
      reasonSet = Set(initial["reasons"] as? [String] ?? [])
    }
  }
}
struct Detail: View {
  @EnvironmentObject var s: Study
  let q: Obj
  @State var provider = "DeepSeek"
  var body: some View {
    ScrollView {
      VStack(spacing: 14) {
        Panel {
          Text(str(q, "stem"))
          ForEach(q["options"] as? [String] ?? [], id: \.self) { Text($0) }
          Text("我的答案：" + str(q, "my_answer"))
          Text("参考答案：" + str(q, "reference") + " · " + str(q, "reference_source")).foregroundStyle(
            .secondary)
          Text((q["reasons"] as? [String] ?? []).joined(separator: "、"))
        }
        Panel {
          Picker("解析", selection: $provider) {
            ForEach(["DeepSeek", "ChatGPT", "华图老师"], id: \.self) { Text($0) }
          }.pickerStyle(.segmented)
          let a = arr(q, "analyses").filter { str($0, "provider") == provider }
          if a.isEmpty { Text("暂无解析") }
          ForEach(a.indices, id: \.self) { i in
            Text("答案：" + str(a[i], "answer")).font(.headline)
            Text(str(a[i], "analysis"))
            Text(str(a[i], "suggestion")).foregroundStyle(.secondary)
          }
        }
        Panel {
          Text("复习结果").font(.headline)
          HStack {
            Button("重做正确") { s.post("/api/review", ["qid": str(q, "id"), "correct": true]) }
            Button("仍然做错") { s.post("/api/review", ["qid": str(q, "id"), "correct": false]) }
          }
          NavigationLink("修改题目及错因") { Confirm(initial: q) }
        }
      }.padding()
    }.navigationTitle("错题详情")
  }
}
struct Analytics: View {
  @EnvironmentObject var s: Study
  @State var importer = false
  @State var exportURL: URL?
  @State var start = Date()
  @State var end = Date()
  @State var module = "全部"
  @State var mode = "independent"
  @State var selected = Set<String>()
  @State var onlySelected = false
  func date(_ d: Date) -> String {
    let f = DateFormatter()
    f.dateFormat = "yyyy-MM-dd"
    f.timeZone = TimeZone(identifier: "Asia/Shanghai")
    return f.string(from: d)
  }
  var body: some View {
    ScrollView {
      VStack(spacing: 14) {
        Panel {
          Text("今日学习报告").font(.headline)
          HStack {
            Metric(label: "有效学习", value: "\(num(s.summary,"minutes")) 分")
            Metric(label: "刷题", value: "\(num(s.summary,"paper_total")) 道")
            Metric(label: "正确", value: "\(num(s.summary,"paper_correct")) 道")
          }
          Button("导出今日报告") { s.export("/api/report", "目标160-学习报告.json") { exportURL = $0 } }
        }
        Panel {
          Text("双AI协作中心").font(.headline)
          Button {
            importer = true
          } label: {
            Label("导入ChatGPT分析 / 计划", systemImage: "square.and.arrow.down")
          }
          DatePicker("开始日期", selection: $start, displayedComponents: .date)
          DatePicker("结束日期", selection: $end, displayedComponents: .date)
          Picker("模块", selection: $module) { ForEach(["全部"] + s.modules, id: \.self) { Text($0) } }
          Picker("模式", selection: $mode) {
            Text("独立解题").tag("independent")
            Text("综合分析").tag("full")
          }
          Toggle("手动指定题目", isOn: $onlySelected)
          if onlySelected {
            ForEach(s.questions.indices, id: \.self) { i in
              let q = s.questions[i]
              let id = str(q, "id")
              Toggle(
                String(str(q, "stem").prefix(40)),
                isOn: Binding(
                  get: { selected.contains(id) },
                  set: { if $0 { selected.insert(id) } else { selected.remove(id) } }))
            }
          }
          Button("导出错题文件") {
            var c = URLComponents()
            c.queryItems = [
              URLQueryItem(name: "start", value: date(start)),
              URLQueryItem(name: "end", value: date(end)), URLQueryItem(name: "mode", value: mode),
            ]
            if module != "全部" { c.queryItems?.append(URLQueryItem(name: "module", value: module)) }
            if onlySelected {
              guard !selected.isEmpty else {
                s.notice = "请至少选择一道题"
                return
              }
              c.queryItems?.append(
                URLQueryItem(name: "ids", value: selected.joined(separator: ",")))
            }
            s.export("/api/export/questions?" + (c.percentEncodedQuery ?? ""), "目标160-错题包.json") {
              exportURL = $0
            }
          }.buttonStyle(.borderedProminent)
        }
        if let u = exportURL {
          Panel { ShareLink(item: u) { Label("分享已生成文件", systemImage: "square.and.arrow.up") } }
        }
      }.padding()
    }.navigationTitle("分析").fileImporter(isPresented: $importer, allowedContentTypes: [.json]) {
      if case .success(let u) = $0 { s.importFile(u) }
    }
  }
}
struct Settings: View {
  @EnvironmentObject var s: Study
  var body: some View {
    Form {
      Section("服务器连接") {
        TextField("https://域名/target160plus", text: $s.serverURL).textInputAutocapitalization(
          .never
        ).autocorrectionDisabled()
        SecureField("study 密码", text: $s.password)
        Button("连接并保存") { s.connect() }
        Text(s.connected ? "已连接 · " + s.version : "未连接")
      }
      Section("目标160+") {
        LabeledContent("客户端", value: "B002 / 0.2.0")
        LabeledContent("AI配置", value: s.meta["ai_configured"] as? Bool == true ? "已配置" : "未配置")
        Text("原生测试版。更新前请导出或同步学习数据。")
      }
    }.navigationTitle("我的")
  }
}
