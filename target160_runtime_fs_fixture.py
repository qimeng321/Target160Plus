"""Runtime filesystem/proc binding primitives. NOT a live runtime entrypoint."""
from __future__ import annotations
import hashlib,json,os,re,stat,sys,unicodedata
from pathlib import PurePosixPath
from target160_release_auth import (ReleaseDenied,need,sha,hex64,intval,keys,abs_path,decode,canonical,pairs,forbid_constant,open_root_chain,secure_read_at,check_dir,ROLE_FIELDS,verify_runtime_bytes)
MAX_INVENTORY=32*1024*1024
MAX_CODE_FILE=2*1024*1024*1024
MAX_FILES=100000
MACHINE_DOMAIN=b'Target160 host identity v1\0'
FIXED_ANCHOR='/etc/target160-release'
FIXED_RUNTIME='/var/lib/target160-release'
FIXED_SOURCE_BASE='/opt/target160-releases'
FIXED_UNIT_BASE='/etc/systemd/system'
def relpath(s):
    return type(s) is str and 1<=len(s)<=1024 and unicodedata.normalize('NFC',s)==s and not s.startswith('/') and all(x not in ('','.','..') for x in s.split('/')) and all(ch.isalnum() or ch in '._+@-/' for ch in s)
def open_child_dir(fd,name,owner):
    need(relpath(name) and '/' not in name,'one directory name')
    n=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    try:check_dir(n,owner);return n
    except BaseException:os.close(n);raise
def split_open(fd,relative,owner):
    need(relpath(relative),'safe relative path');names=relative.split('/');cur=os.dup(fd)
    try:
        check_dir(cur,owner)
        for name in names[:-1]:
            new=open_child_dir(cur,name,owner);os.close(cur);cur=new
        return cur,names[-1]
    except BaseException:os.close(cur);raise
def exact_read_relative(rootfd,relative,*,owner,group,mode,limit):
    p,n=split_open(rootfd,relative,owner)
    try:return secure_read_at(p,n,owner=owner,group=group,mode=mode,limit=limit)
    finally:os.close(p)
def file_digest_relative(rootfd,relative,*,owner,mode=None,group=None,limit=MAX_CODE_FILE):
    p,n=split_open(rootfd,relative,owner)
    try:
        fd=os.open(n,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=p)
        try:
            a=os.fstat(fd);m=stat.S_IMODE(a.st_mode)
            need(stat.S_ISREG(a.st_mode) and a.st_uid==owner and a.st_nlink==1 and not m&0o6022 and 0<=a.st_size<=limit,'untrusted installed file')
            need((mode is None or m==mode) and (group is None or a.st_gid==group),'installed file mode/group mismatch')
            h=hashlib.sha256();length=0
            while True:
                b=os.read(fd,1024*1024)
                if not b:break
                length+=len(b);need(length<=limit,'file changed above size limit');h.update(b)
            b=os.fstat(fd)
            need(length==a.st_size and (a.st_dev,a.st_ino,a.st_size,a.st_mode,a.st_uid,a.st_gid,a.st_nlink,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mode,b.st_uid,b.st_gid,b.st_nlink,b.st_mtime_ns,b.st_ctime_ns),'installed file changed while hashing')
            return h.hexdigest()
        finally:os.close(fd)
    finally:os.close(p)
def machine_digest(raw):
    need(type(raw) is bytes and re.fullmatch(rb'[0-9a-f]{32}\n?',raw) and raw.rstrip(b'\n')!=b'0'*32,'invalid system machine-id')
    return sha(MACHINE_DOMAIN+raw.rstrip(b'\n'))
def read_actual_machine():
    fd=open_root_chain('/etc',owner=0)
    try:
        try:raw=secure_read_at(fd,'machine-id',owner=0,group=0,mode=0o444,limit=34)
        except ReleaseDenied:raw=secure_read_at(fd,'machine-id',owner=0,group=0,mode=0o644,limit=34)
        return machine_digest(raw)
    finally:os.close(fd)
def cgroup_unit(raw):
    need(type(raw) is bytes and len(raw)<=8192,'bounded proc cgroup')
    m=re.fullmatch(rb'0::/system\.slice/(target160-[a-z0-9_-]{1,96}\.service)\n?',raw)
    need(m is not None,'not expected cgroup-v2 systemd unit')
    return m.group(1).decode('ascii')
def actual_process_identity():
    with open('/proc/self/cgroup','rb') as f:raw=f.read(8193)
    return {'uid':os.geteuid(),'gid':os.getegid(),'supplementary_gids':sorted(set(os.getgroups())),'unit':cgroup_unit(raw)}
def scan_inventory(rootfd,manifest_rel,raw,*,owner,expected_sha256):
    need(type(raw) is bytes and 0<len(raw)<=MAX_INVENTORY and sha(raw)==expected_sha256,'inventory bytes/digest')
    try:p=json.loads(raw.decode('utf-8','strict'),object_pairs_hook=pairs,parse_constant=forbid_constant)
    except (UnicodeError,ValueError,RecursionError) as e:raise ReleaseDenied('invalid inventory JSON') from e
    need(keys(p,{'schema','files'}) and p['schema']=='target160-installed-inventory-v1','inventory schema')
    files=p['files'];need(type(files) is list and 0<len(files)<=MAX_FILES,'inventory count');expected={}
    for row in files:
        need(keys(row,{'path','sha256','mode'}) and relpath(row['path']) and hex64(row['sha256']) and intval(row['mode'],0,0o777) and not row['mode']&0o022,'inventory row')
        need(row['path']!=manifest_rel and row['path'] not in expected,'inventory duplicate or self reference');expected[row['path']]=row
    need(list(expected)==sorted(expected),'sorted inventory');seen=set();dirs=set()
    for k in [*expected,manifest_rel]:
        components=k.split('/');dirs.update('/'.join(components[:i]) for i in range(1,len(components)))
    need(len(dirs)<=MAX_FILES,'inventory directory count')
    def walk(fd,prefix='',depth=0):
        need(depth<=64,'inventory depth');check_dir(fd,owner)
        for name in sorted(os.listdir(fd)):
            need(relpath(name) and '/' not in name,'unsafe filesystem name');path=prefix+name;need(len(seen)<=MAX_FILES,'inventory traversal bound')
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                need(path in dirs,'unlisted directory');child=open_child_dir(fd,name,owner)
                try:walk(child,path+'/',depth+1)
                finally:os.close(child)
            else:
                need(path==manifest_rel or path in expected,'unlisted installed path')
                if path==manifest_rel:need(file_digest_relative(rootfd,path,owner=owner,mode=0o644,limit=MAX_INVENTORY)==expected_sha256,'inventory changed after reading')
                else:
                    row=expected[path];need(file_digest_relative(rootfd,path,owner=owner,mode=row['mode'])==row['sha256'],'installed content digest mismatch');seen.add(path)
    walk(rootfd);need(seen==set(expected),'missing installed file');return len(seen)
def immutable_inventory(rootfd,manifest_rel,*,owner,group,expected_sha256):
    raw=exact_read_relative(rootfd,manifest_rel,owner=owner,group=group,mode=0o644,limit=MAX_INVENTORY)
    return scan_inventory(rootfd,manifest_rel,raw,owner=owner,expected_sha256=expected_sha256)
def open_absolute_parent(path):
    need(abs_path(path),'canonical protected absolute path');p=PurePosixPath(path)
    return open_root_chain(str(p.parent),owner=0),p.name
def root_digest(path,*,group=0,mode=None):
    p,n=open_absolute_parent(path)
    try:return file_digest_relative(p,n,owner=0,mode=mode,group=group)
    finally:os.close(p)
def role_binding(*,role_config_path,role_config_gid,entrypoint_path,unit_path):
    '''Path arguments must only come from a sealed reviewed map, never env/requests.'''
    identity=actual_process_identity();need(identity['uid']>0 and identity['gid']>0,'runtime is nonroot')
    need(unit_path==FIXED_UNIT_BASE+'/'+identity['unit'],'unit path vs actual cgroup')
    python=os.path.realpath('/proc/self/exe');need(python==os.path.realpath(sys.executable),'interpreter executable mismatch')
    cfg_parent,cfg_name=open_absolute_parent(role_config_path)
    try:cfg_raw=secure_read_at(cfg_parent,cfg_name,owner=0,group=role_config_gid,mode=0o640,limit=256*1024)
    finally:os.close(cfg_parent)
    d={**identity,'interpreter_path':python,'interpreter_sha256':root_digest(python,group=0),'unit_path':unit_path,'unit_sha256':root_digest(unit_path,group=0,mode=0o644),'role_config_path':role_config_path,'role_config_gid':role_config_gid,'role_config_sha256':sha(cfg_raw),'entrypoint_path':entrypoint_path,'entrypoint_sha256':root_digest(entrypoint_path,group=0)}
    need(keys(d,ROLE_FIELDS),'runtime role contract mismatch');return d,cfg_raw

def fixture_read_active_ledger(fd,*,owner,group):
    raw=secure_read_at(fd,'current-activation.json',owner=owner,group=group,mode=0o644);p=decode(raw)
    need(keys(p,{'activation_epoch','activation_id','activation_receipt_sha256'}) and intval(p['activation_epoch'],1) and hex64(p['activation_id']) and hex64(p['activation_receipt_sha256']),'invalid ledger');return p

def verify_fixture_from_fd(fd,sourcefd,*,owner,group,role,actual_role,actual_machine_sha256,expected_release,now):
    '''Test-only anchored FDs; caller fixture facts are not formal proof.'''
    key=secure_read_at(fd,'ed25519.pub',owner=owner,group=group,mode=0o644,limit=32)
    receipt=secure_read_at(fd,'activation.json',owner=owner,group=group,mode=0o644);state=secure_read_at(fd,'runtime-state.json',owner=owner,group=group,mode=0o644)
    ledger=fixture_read_active_ledger(fd,owner=owner,group=group)
    n=immutable_inventory(sourcefd,'manifest.json',owner=owner,group=group,expected_sha256=expected_release['installed_inventory_sha256'])
    v=verify_runtime_bytes(receipt,state,key,now=now,actual_machine_sha256=actual_machine_sha256,expected_release=expected_release,role=role,actual_role=actual_role,expected_current_activation=ledger)
    return v,n

def verify_runtime_formal(*args,**kwargs):raise ReleaseDenied('formal runtime wrapper not approved; do not enable production')
