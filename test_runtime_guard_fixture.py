import os,sys,stat,fcntl,tempfile,time
from pathlib import Path
from target160_runtime_guard import *
owner=os.geteuid();group=os.getegid();count=0
if group==0:group=65534
if owner==0:os.setgroups(sorted(set(os.getgroups()+[group])))
assert group>0
def passed(name):
 global count
 count+=1;print('PASS',name,flush=True)
def refused(name,fn):
 try:fn()
 except (ReleaseDenied,OSError):passed(name)
 else:raise AssertionError(name)
with tempfile.TemporaryDirectory(prefix='target160-guard-FIXTURE-') as td:
 p=Path(td);p.chmod(0o755);lock=p/'runtime.guard';lock.write_bytes(b'fixture guard only\n');os.chmod(lock,0o640)
 if owner==0:os.chown(lock,0,group)
 st=lock.stat();fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 opt={'owner':owner,'group':group,'dev':st.st_dev,'ino':st.st_ino,'timeout_ms':100}
 def attempt(**kw):
  with shared_guard_at(fd,**{**opt,**kw}):pass
 def exclusive():
  x=os.open(lock,os.O_RDONLY)
  try:fcntl.flock(x,fcntl.LOCK_EX|fcntl.LOCK_NB)
  finally:os.close(x)
 try:
  attempt();passed('valid exact guarded inode SH')
  with shared_guard_at(fd,**opt):
   with shared_guard_at(fd,**opt):refused('two actual SH locks deny EX',exclusive)
   refused('remaining SH denies EX',exclusive)
  exclusive();passed('fully drained SH permits EX')
  x=os.open(lock,os.O_RDONLY);fcntl.flock(x,fcntl.LOCK_EX|fcntl.LOCK_NB)
  try:
   start=time.monotonic();refused('EX denies new SH bounded wait',attempt);assert time.monotonic()-start<1
   pid=os.fork()
   if pid==0:
    try:
     os.close(x)
     if owner==0:os.setgroups([group]);os.setgid(group);os.setuid(65534)
     try:attempt(timeout_ms=100)
     except ReleaseDenied:os._exit(0)
     except OSError:os._exit(2)
     os._exit(3)
    except BaseException:os._exit(4)
   _,status=os.waitpid(pid,0);assert os.waitstatus_to_exitcode(status)==0;passed('real child process denied SH while parent EX')
  finally:os.close(x)
  attempt();passed('release EX permits fresh SH')
  refused('wrong guard inode',lambda:attempt(ino=st.st_ino+1));refused('wrong guard group',lambda:attempt(group=group+1));refused('unbounded timeout',lambda:attempt(timeout_ms=10001))
  lock.chmod(0o666);refused('writable guard mode',attempt);lock.chmod(0o640)
  p.chmod(0o777);refused('untrusted directory mode',attempt);p.chmod(0o755)
  os.link(lock,p/'hardlink');refused('hardlinked guard',attempt);(p/'hardlink').unlink()
  lock.rename(p/'old');lock.symlink_to('old');refused('symlinked guard',attempt);lock.unlink();(p/'old').rename(lock)
  lock.rename(p/'old');lock.write_bytes(b'new inode');lock.chmod(0o640)
  if owner==0:os.chown(lock,0,group)
  refused('replaced guard even if same mode',attempt);lock.unlink();(p/'old').rename(lock)
  if owner==0:
   pid=os.fork()
   if pid==0:
    try:
     os.setgroups([group]);os.setgid(group);os.setuid(65534);attempt()
     try:q=os.open('runtime.guard',os.O_WRONLY,dir_fd=fd);os.close(q);os._exit(4)
     except PermissionError:os._exit(0)
    except BaseException:os._exit(5)
   _,status=os.waitpid(pid,0);assert os.waitstatus_to_exitcode(status)==0;passed('actual nonroot service group reads root-owned guard but cannot write')
  else:print('NOT_RUN privileged owner split',flush=True)
  assert lock.read_bytes()==b'fixture guard only\n';assert lock.stat().st_ino==st.st_ino;passed('guard original bytes and inode preserved')
 finally:os.close(fd)
print('PASS_GUARD_FIXTURE_ONLY',count,'actual_root_owner',owner==0,flush=True)
