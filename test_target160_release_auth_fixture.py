from target160_release_auth import *
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from pathlib import Path
secret=Ed25519PrivateKey.generate();pub=secret.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
def sign(p):return canonical({'schema':SCHEMA,'payload':p,'signature':base64.urlsafe_b64encode(secret.sign(DOMAIN+canonical(p))).decode().rstrip('='),'key_id':sha(pub)})
def h(k):return sha(k.encode())
now=1700000000
m={k:h(k) for k in M_DIGESTS};m.update(kind='MAINTENANCE_COMMIT',permit_id=h('fixture-only-permit'),window_id='fixture-window',scope='FULL',approved_operations=['MIGRATE_COMMIT'],approved_at=now-50,not_before=now-30,expires_at=now+100)
mb={k:m[k] for k in M_BIND}
def V(raw=None,**kw):
    a={'now':now,'actual_machine_sha256':m['machine_id_sha256'],'expected_binding':mb};a.update(kw)
    return verify_maintenance_bytes(sign(m) if raw is None else raw,pub,**a)
count=0
def passed(name):
    global count;count+=1;print('PASS',name)
def refuse(name,fn,errors=(ReleaseDenied,)):
    try:fn()
    except errors:passed(name)
    else:raise RuntimeError('unexpected acceptance '+name)
assert V().operation=='MIGRATE_COMMIT';passed('signed exact fixture')
refuse('wrong machine',lambda:V(actual_machine_sha256=h('other')))
refuse('wrong operation',lambda:V(operation='ACTIVATE_RUNTIME'))
refuse('absent binding',lambda:V(expected_binding={}))
refuse('wrong code hash',lambda:V(expected_binding={**mb,'code_plan_sha256':h('other')}))
refuse('expiry',lambda:V(now=now+100))
refuse('clock before window',lambda:V(now=now-31))
refuse('commit window >600',lambda:V(sign({**m,'expires_at':now+700})))
refuse('cross-scope CORE unsupported',lambda:V(sign({**m,'scope':'CORE_SCOPED'}),expected_binding={**mb,'scope':'CORE_SCOPED'}))
refuse('no exact owner authorization digest',lambda:V(sign({k:v for k,v in m.items() if k!='owner_exact_artifact_confirmation_sha256'})))
refuse('extra unreviewed field',lambda:V(sign({**m,'production_apply':True})))
refuse('nested duplicate JSON key',lambda:V(sign(m).replace(b'"scope":"FULL"',b'"scope":"CORE_SCOPED","scope":"FULL"')))
env=decode(sign(m));env['payload']['prepared_summary_sha256']=h('tampered');refuse('tampered prepared state',lambda:V(canonical(env)))
env=decode(sign(m));env['key_id']=h('wrong key');refuse('wrong trust anchor',lambda:V(canonical(env)))
r={k:h(k) for k in R_DIGESTS};r.update(kind='RUNTIME_ACTIVATION',activation_id=h('fixture activation'),activation_epoch=12,activated_at=now-3600*24,scope='FULL',source_root='/opt/fixture',inventory_path='/opt/fixture/manifest.json',allowed_tools=sorted('fixture_tool_%02d'%x for x in range(44)),write_tools=sorted('fixture_tool_%02d'%x for x in range(17)))
r['machine_id_sha256']=m['machine_id_sha256'];r['roles']={}
for j,role in enumerate(sorted(ROLES)):
    r['roles'][role]={'uid':100+j,'gid':200+j,'supplementary_gids':[300+j],'unit':'target160-'+role+'.service','unit_path':'/etc/fixture/target160-'+role+'.service','unit_sha256':h(role+'unit'),'interpreter_path':'/usr/bin/python3.12','interpreter_sha256':h('python'),'role_config_path':'/etc/fixture/'+role+'.json','role_config_sha256':h(role+'config'),'role_config_gid':200+j,'entrypoint_path':'/opt/fixture/'+role+'.py','entrypoint_sha256':h(role+'entry')}
rb={k:r[k] for k in R_BIND};receipt=sign(r)
s={'kind':'RUNTIME_STATE','activation_id':r['activation_id'],'activation_epoch':12,'machine_id_sha256':r['machine_id_sha256'],'activation_receipt_sha256':sha(receipt),'enabled':True,'updated_at':now-1}
def A(raw=receipt,st=None,**kw):
    a={'now':now,'actual_machine_sha256':r['machine_id_sha256'],'expected_release':rb,'role':'gateway','actual_role':r['roles']['gateway'],'expected_current_activation':{'activation_epoch':12,'activation_id':r['activation_id'],'activation_receipt_sha256':sha(receipt)}};a.update(kw)
    return verify_runtime_bytes(raw,sign(s) if st is None else st,pub,**a)
assert A().role=='gateway';passed('persistent activation valid after maintenance window')
refuse('wrong actual uid',lambda:A(actual_role={**r['roles']['gateway'],'uid':666}))
refuse('wrong actual role config',lambda:A(actual_role={**r['roles']['gateway'],'role_config_sha256':h('other')}))
refuse('wrong systemd unit path',lambda:A(actual_role={**r['roles']['gateway'],'unit_path':'/etc/fixture/other.service'}))
refuse('wrong systemd unit hash',lambda:A(actual_role={**r['roles']['gateway'],'unit_sha256':h('other')}))
refuse('wrong final manifest hash',lambda:V(expected_binding={**mb,'final_manifest_sha256':h('other')}))
refuse('revoked state',lambda:A(st=sign({**s,'enabled':False})))
refuse('stale state epoch',lambda:A(st=sign({**s,'activation_epoch':11})))
refuse('old signed pair rejected by independently newer ledger',lambda:A(expected_current_activation={'activation_epoch':13,'activation_id':h('new activation'),'activation_receipt_sha256':h('new receipt')}))
refuse('absent independent activation ledger',lambda:A(expected_current_activation={}))
refuse('wrong active receipt hash',lambda:A(st=sign({**s,'activation_receipt_sha256':h('stale')})))
refuse('runtime cannot consume migration envelope',lambda:A(raw=sign(m)))
refuse('maintenance cannot consume activation',lambda:V(raw=receipt))
refuse('role absent',lambda:A(role='unknown'))
refuse('scope expansion with same count',lambda:A(raw=sign({**r,'allowed_tools':sorted(['other']+r['allowed_tools'][1:])})))
refuse('unapproved production maintenance wrapper',lambda:verify_maintenance())
refuse('unapproved production runtime wrapper',lambda:verify_runtime())
uid=os.geteuid();gid=os.getegid()
with TemporaryDirectory(prefix='target160-release-auth-fixture-') as root:
    p=Path(root);p.chmod(0o700);dfd=os.open(root,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
    try:
        p1=p/'valid.json';p1.write_bytes(sign(m));p1.chmod(0o600)
        def read(n):return secure_read_at(dfd,n,owner=uid,group=gid,mode=0o600)
        assert read('valid.json')==p1.read_bytes();passed('secure actual regular FD read')
        refuse('path traversal',lambda:read('../valid.json'))
        p1.chmod(0o666);refuse('unsafe writable permit',lambda:read('valid.json'));p1.chmod(0o600)
        (p/'link.json').symlink_to(p1);refuse('symlink permit',lambda:read('link.json'),(ReleaseDenied,OSError))
        os.link(p1,p/'hardlink.json');refuse('hardlink permit',lambda:read('valid.json'));(p/'hardlink.json').unlink()
        raw=read('valid.json')
        def reserve(variant=raw,summary=m['prepared_summary_sha256']):return verify_and_reserve_fixture_at(dfd,variant,pub,owner=uid,now=now,actual_machine_sha256=m['machine_id_sha256'],expected_binding=mb,prepared_summary_sha256=summary)
        refuse('prepared digest mismatch before consume',lambda:reserve(summary=h('other')))
        assert not (p/(m['permit_id']+'.json')).exists();passed('failed verify creates no marker')
        def race(_):
            try:reserve();return True
            except ReleaseDenied:return False
        with ThreadPoolExecutor(max_workers=8) as ex:assert sum(ex.map(race,range(8)))==1
        passed('one durable consume of eight concurrent attempts')
        marker=read(m['permit_id']+'.json');assert decode(marker)['kind']=='COMMIT_INTENT' and decode(marker)['permit_sha256']==sha(raw);passed('actual fsync intent marker and bound digest')
        refuse('durable replay',lambda:reserve())
        variant=json.dumps(decode(raw),ensure_ascii=False,indent=2).encode();assert variant!=raw and V(variant).permit_id==m['permit_id'];refuse('same signed payload reserialized replay',lambda:reserve(variant))
        (p/(m['permit_id']+'.json')).write_bytes(b'')
        refuse('crash empty prior intent cannot be reused',lambda:reserve())
    finally:os.close(dfd)
print('PASS_FIXTURE_ONLY',count)
