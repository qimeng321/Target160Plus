from __future__ import annotations
import os,stat,fcntl,time
from contextlib import contextmanager
from target160_release_auth import ReleaseDenied,need,intval,check_dir
@contextmanager
def shared_guard_at(parentfd,*,owner,group,dev,ino,timeout_ms=5000):
    """Fixture FD or reviewed fixed-root policy. Never create/remove/write lock."""
    need(intval(owner,0,2**31-1) and intval(group,1,2**31-1) and intval(dev,1) and intval(ino,1) and intval(timeout_ms,0,10000),'guard policy')
    need(group in {os.getegid(),*os.getgroups()},'guard group');check_dir(parentfd,owner)
    fd=os.open('runtime.guard',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parentfd)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_uid==owner and a.st_gid==group and stat.S_IMODE(a.st_mode)==0o640 and a.st_nlink==1 and (a.st_dev,a.st_ino)==(dev,ino),'guard permission/inode')
        end=time.monotonic()+timeout_ms/1000
        while True:
            try:fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB);break
            except BlockingIOError:need(time.monotonic()<end,'guard busy');time.sleep(min(0.01,max(0,end-time.monotonic())))
        b=os.stat('runtime.guard',dir_fd=parentfd,follow_symlinks=False)
        need((b.st_dev,b.st_ino,b.st_uid,b.st_gid,b.st_mode,b.st_nlink)==(a.st_dev,a.st_ino,a.st_uid,a.st_gid,a.st_mode,a.st_nlink),'guard path changed')
        yield
    finally:os.close(fd)
