#!/usr/bin/env python3
"""Run a command in a PTY of a fixed size so asciinema records a known width.

Used as:  python3 ptyrun.py asciinema rec --overwrite -c "bash scenes.sh N" out.cast
The fixed 30x110 window is what makes the rendered frame width deterministic,
which the crop/scale step in build.sh depends on.
"""
import fcntl, os, pty, select, struct, sys, termios

ROWS, COLS = 30, 110
cmd = sys.argv[1:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
while True:
    try:
        r, _, _ = select.select([fd], [], [])
    except (OSError, select.error):
        break
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    os.write(1, data)
os.waitpid(pid, 0)
