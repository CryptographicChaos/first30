import os, pty, sys, select, time, re
# usage: ptyrun.py "answer1|answer2|..." cmd args...
answers = sys.argv[1].split('|') if sys.argv[1] else []
cmd = sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    os.environ['TERM'] = 'dumb'
    os.execvp(cmd[0], cmd)
buf = b''; last = time.time(); start = time.time(); nxt = 0
while True:
    r, _, _ = select.select([fd], [], [], 0.4)
    if r:
        try: d = os.read(fd, 65536)
        except OSError: break
        if not d: break
        buf += d; last = time.time()
    else:
        idle = time.time() - last
        if idle > 1.5 and nxt < len(answers):
            os.write(fd, (answers[nxt] + '\n').encode()); nxt += 1; last = time.time()
        elif idle > float(os.environ.get('PTY_IDLE', '25')) or time.time() - start > float(os.environ.get('PTY_MAX', '240')):
            break
    try:
        p, st = os.waitpid(pid, os.WNOHANG)
        if p:
            time.sleep(0.3)
            try:
                while True:
                    r, _, _ = select.select([fd], [], [], 0.2)
                    if not r: break
                    d = os.read(fd, 65536)
                    if not d: break
                    buf += d
            except OSError: pass
            break
    except ChildProcessError: break
try: os.kill(pid, 9)
except Exception: pass
sys.stdout.write(re.sub(r'\x1b\[[0-9;]*m', '', buf.decode('utf-8', 'replace')).replace('\r', ''))
