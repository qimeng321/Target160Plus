from __future__ import annotations
import base64,hashlib,hmac,json,os,re,stat,time
from dataclasses import dataclass
from pathlib import PurePosixPath
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
DOMAIN=b'Target160 Release Authorization v1\x00'
MAX=256*1024
HEX=re.compile(r'[a-f0-9]{64}')
ID=re.compile(r'[a-z0-9][a-z0-9_-]{0,63}')
TOOL=re.compile(r'[A-Za-z][A-Za-z0-9_]{0,127}')
SCHEMA='target160-signed-envelope-v1'
SCOPES=frozenset({'FULL'})
ROLES=frozenset({'admin','worker','gateway','private','broker'})
M_DIGESTS=frozenset('approved_by_owner_hash owner_confirmation_sha256 owner_exact_artifact_confirmation_sha256 machine_id_sha256 candidate_source_sha256 candidate_increment_sha256 increment_manifest_sha256 final_artifact_sha256 final_manifest_sha256 final_executor_sha256 code_plan_sha256 db_plan_sha256 raw_state_sha256 canonical_state_sha256 fresh_backup_report_sha256 fresh_restore_report_sha256 high_joint_report_sha256 target_resource_rehearsal_sha256 gate_receipts_sha256 prepared_summary_sha256'.split())
M_BIND=M_DIGESTS|{'window_id','scope','approved_operations','approved_at','not_before','expires_at'}
M_FIELDS=M_BIND|{'kind','permit_id','approved_at','not_before','expires_at'}
R_DIGESTS=frozenset('machine_id_sha256 final_artifact_sha256 final_manifest_sha256 installed_inventory_sha256 maintenance_permit_sha256 post_activation_report_sha256'.split())
R_BIND=R_DIGESTS|{'scope','source_root','inventory_path','roles','allowed_tools','write_tools'}
R_FIELDS=R_BIND|{'kind','activation_id','activation_epoch','activated_at'}
STATE_FIELDS={'kind','activation_id','activation_epoch','machine_id_sha256','activation_receipt_sha256','enabled','updated_at'}
ROLE_FIELDS={'uid','gid','supplementary_gids','unit','unit_path','unit_sha256','interpreter_path','interpreter_sha256','role_config_path','role_config_sha256','role_config_gid','entrypoint_path','entrypoint_sha256'}
class ReleaseDenied(ValueError):pass
def need(ok,why):
    if not ok: raise ReleaseDenied(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def hex64(x):return type(x) is str and bool(HEX.fullmatch(x))
def intval(x,lo=0,hi=2**63-1):return type(x) is int and lo<=x<=hi
def keys(x,k):return type(x) is dict and set(x)==set(k)
def canonical(o):
    try:return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')
    except (UnicodeError,ValueError,TypeError) as e:raise ReleaseDenied('invalid canonical JSON') from e
def pairs(xs):
    d={}
    for k,v in xs:
        need(k not in d,'duplicate JSON key');d[k]=v
    return d
def forbid_constant(v):raise ReleaseDenied('non-finite JSON constant')
def decode(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX,'bounded bytes')
    try:return json.loads(raw.decode('utf-8','strict'),object_pairs_hook=pairs,parse_constant=forbid_constant)
    except (UnicodeError,ValueError) as e:raise ReleaseDenied('invalid JSON') from e
def b64decode(s):
    need(type(s) is str and re.fullmatch(r'[A-Za-z0-9_-]{86}',s) is not None,'signature form')
    try:b=base64.urlsafe_b64decode(s+'==')
    except (ValueError,TypeError) as e:raise ReleaseDenied('signature form') from e
    need(len(b)==64 and base64.urlsafe_b64encode(b).decode().rstrip('=')==s,'noncanonical signature')
    return b
def signed(raw,key):
    need(type(key) is bytes and len(key)==32,'Ed25519 raw trusted key')
    env=decode(raw);need(keys(env,{'schema','payload','signature','key_id'}) and env['schema']==SCHEMA,'envelope schema')
    need(hex64(env['key_id']) and hmac.compare_digest(env['key_id'],sha(key)),'untrusted key id')
    p=env['payload'];need(type(p) is dict,'payload object')
    try:Ed25519PublicKey.from_public_bytes(key).verify(b64decode(env['signature']),DOMAIN+canonical(p))
    except Exception as e:raise ReleaseDenied('signature invalid') from e
    return p
def bind(p,expected,required):
    need(keys(expected,required),'missing or extra independently validated bindings')
    for k in required:need(canonical(p[k])==canonical(expected[k]),'binding mismatch: '+k)
def abs_path(s):
    return type(s) is str and 1<len(s)<=4096 and s.startswith('/') and '\x00' not in s and str(PurePosixPath(s))==s and '..' not in PurePosixPath(s).parts and not s.startswith('//')
def tool_list(x):
    return type(x) is list and 0<len(x)<=512 and all(type(t) is str and TOOL.fullmatch(t) for t in x) and x==sorted(set(x))
def role_shape(r):
    need(keys(r,ROLE_FIELDS),'role fields mismatch')
    need(all(intval(r[k],1,2**31-1) for k in ('uid','gid','role_config_gid')),'nonroot role and group IDs')
    g=r['supplementary_gids'];need(type(g) is list and len(g)<=64 and all(intval(v,1,2**31-1) for v in g) and g==sorted(set(g)),'exact supplementary groups')
    need(type(r['unit']) is str and re.fullmatch(r'target160-[a-z0-9_-]{1,96}\.service',r['unit']) is not None,'service unit')
    need(all(abs_path(r[k]) for k in ('unit_path','interpreter_path','role_config_path','entrypoint_path')),'role paths')
    need(all(hex64(r[k]) for k in ('unit_sha256','interpreter_sha256','role_config_sha256','entrypoint_sha256')),'role hashes')
@dataclass(frozen=True)
class VerifiedMaintenance:
    digest:str; permit_id:str; window_id:str; scope:str; operation:str
    prepared_summary_sha256:str; not_before:int; expires_at:int
@dataclass(frozen=True)
class VerifiedActivation:
    digest:str; activation_id:str; epoch:int; scope:str; role:str
    uid:int; gid:int; allowed_tools:tuple; write_tools:tuple
def verify_maintenance_bytes(raw,key,*,now,actual_machine_sha256,expected_binding,operation='MIGRATE_COMMIT'):
    p=signed(raw,key);need(keys(p,M_FIELDS) and p['kind']=='MAINTENANCE_COMMIT','not an exact maintenance-commit permit')
    need(type(p['scope']) is str and p['scope'] in SCOPES and hex64(p['permit_id']) and type(p['window_id']) is str and bool(ID.fullmatch(p['window_id'])),'scope/permit/window')
    need(all(hex64(p[k]) for k in M_DIGESTS),'required digest format')
    need(p['machine_id_sha256']==actual_machine_sha256 and hex64(actual_machine_sha256),'wrong machine')
    need(operation=='MIGRATE_COMMIT' and p['approved_operations']==['MIGRATE_COMMIT'],'only explicit migrate-commit operation')
    a,b,c=(p['approved_at'],p['not_before'],p['expires_at']);need(all(intval(x) for x in (a,b,c,now)) and a<=b<=now<c and c-a<=3600 and 0<c-b<=600,'approval/commit window expired or invalid')
    bind(p,expected_binding,M_BIND)
    return VerifiedMaintenance(sha(raw),p['permit_id'],p['window_id'],p['scope'],operation,p['prepared_summary_sha256'],b,c)
def verify_runtime_bytes(receipt,state,key,*,now,actual_machine_sha256,expected_release,role,actual_role,expected_current_activation):
    p=signed(receipt,key);q=signed(state,key)
    need(keys(p,R_FIELDS) and p['kind']=='RUNTIME_ACTIVATION' and keys(q,STATE_FIELDS) and q['kind']=='RUNTIME_STATE','runtime schemas')
    need(type(p['scope']) is str and p['scope'] in SCOPES and hex64(p['activation_id']) and intval(p['activation_epoch'],1) and intval(p['activated_at']) and intval(now) and p['activated_at']<=now,'activation identity/time')
    need(all(hex64(p[k]) for k in R_DIGESTS) and p['machine_id_sha256']==actual_machine_sha256,'activation machine or digest')
    need(abs_path(p['source_root']) and abs_path(p['inventory_path']) and p['inventory_path'].startswith(p['source_root']+'/'),'inventory path binding')
    need(keys(p['roles'],ROLES) and type(role) is str and role in ROLES,'exact five role map')
    for r in p['roles'].values():role_shape(r);need(r['entrypoint_path'].startswith(p['source_root']+'/'),'entrypoint escaped source root')
    need(tool_list(p['allowed_tools']) and tool_list(p['write_tools']) and set(p['write_tools'])<=set(p['allowed_tools']) and len(p['allowed_tools'])==44 and len(p['write_tools'])==17,'full scope exact tool counts')
    bind(p,expected_release,R_BIND)
    need(keys(actual_role,ROLE_FIELDS) and canonical(actual_role)==canonical(p['roles'][role]),'actual role identity/config/code mismatch')
    need(q['enabled'] is True and q['activation_id']==p['activation_id'] and type(q['activation_epoch']) is int and q['activation_epoch']==p['activation_epoch'] and q['machine_id_sha256']==actual_machine_sha256 and q['activation_receipt_sha256']==sha(receipt) and intval(q['updated_at']) and p['activated_at']<=q['updated_at']<=now,'activation revoked, stale or not current')
    need(keys(expected_current_activation,{'activation_epoch','activation_id','activation_receipt_sha256'}) and canonical(expected_current_activation)==canonical({'activation_epoch':p['activation_epoch'],'activation_id':p['activation_id'],'activation_receipt_sha256':sha(receipt)}),'independent active epoch/receipt mismatch')
    r=p['roles'][role];return VerifiedActivation(sha(receipt),p['activation_id'],p['activation_epoch'],p['scope'],role,r['uid'],r['gid'],tuple(p['allowed_tools']),tuple(p['write_tools']))
# Future production resolution must use fixed root anchor and owner=0.
def check_dir(fd,owner,private=False):
    s=os.fstat(fd);need(stat.S_ISDIR(s.st_mode) and s.st_uid==owner and not s.st_mode&0o022,'untrusted directory')
    if private:need(stat.S_IMODE(s.st_mode)==0o700,'private directory mode')
def open_root_chain(path,*,owner=0,private_final=False):
    need(abs_path(path),'absolute canonical path')
    components=PurePosixPath(path).parts[1:]
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        check_dir(fd,owner)
        for c in components:
            n=os.open(c,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd);fd=n;check_dir(fd,owner)
        if private_final:check_dir(fd,owner,True)
        return fd
    except BaseException:os.close(fd);raise
def secure_read_at(dirfd,name,*,owner,group,mode,limit=MAX):
    need(type(name) is str and name not in ('.','..') and '/' not in name and '\\' not in name and '\x00' not in name,'one canonical filename')
    check_dir(dirfd,owner)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dirfd)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_uid==owner and a.st_gid==group and a.st_nlink==1 and stat.S_IMODE(a.st_mode)==mode and 0<a.st_size<=limit,'untrusted file mode/ownership/type/size')
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(limit+1)
        b=os.fstat(fd);need(len(raw)==a.st_size<=limit and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns),'file changed while reading')
        return raw
    finally:os.close(fd)
def _reserve_verified_at(dirfd,verified,*,owner,now,prepared_summary_sha256):
    # Any existing marker, partial write or fsync failure refuses; never unlink.
    need(type(verified) is VerifiedMaintenance and os.geteuid()==owner and intval(now) and verified.not_before<=now<verified.expires_at and hex64(verified.permit_id) and prepared_summary_sha256==verified.prepared_summary_sha256,'consume binding or expiry')
    check_dir(dirfd,owner,True);name=verified.permit_id+'.json'
    try:fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=dirfd)
    except FileExistsError as e:raise ReleaseDenied('permit already reserved/consumed') from e
    try:
        os.fsync(dirfd)
        b=canonical({'kind':'COMMIT_INTENT','permit_sha256':verified.digest,'permit_id':verified.permit_id,'window_id':verified.window_id,'operation':verified.operation,'prepared_summary_sha256':prepared_summary_sha256,'reserved_at':now})
        with os.fdopen(fd,'wb',closefd=False) as f:f.write(b);f.flush();os.fsync(f.fileno())
        os.fsync(dirfd)
    finally:os.close(fd)
    return name
def verify_and_reserve_fixture_at(dirfd,raw,key,*,owner,now,actual_machine_sha256,expected_binding,prepared_summary_sha256):
    v=verify_maintenance_bytes(raw,key,now=now,actual_machine_sha256=actual_machine_sha256,expected_binding=expected_binding)
    _reserve_verified_at(dirfd,v,owner=owner,now=now,prepared_summary_sha256=prepared_summary_sha256)
    return v
def verify_maintenance(*args,**kw):raise ReleaseDenied('production maintenance wrapper not approved')
def verify_runtime(*args,**kw):raise ReleaseDenied('production runtime wrapper not approved')
