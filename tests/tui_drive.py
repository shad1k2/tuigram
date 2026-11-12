#!/usr/bin/env python3
"""Драйвер TUI через псевдо-терминал.

Небольшой эмулятор терминала: раскладывает ANSI-последовательности
(курсор, стирание) по сетке строк/колонок, чтобы увидеть реальную
вёрстку, а не склейку текста.
"""
import fcntl, os, pty, re, select, struct, sys, termios, time

KEYS = sys.argv[1] if len(sys.argv) > 1 else ""
BIN = sys.argv[2] if len(sys.argv) > 2 else "./build/tuigram"
ROWS, COLS = 24, 100


class Screen:
    def __init__(self, rows, cols):
        self.rows, self.cols = rows, cols
        self.grid = [[" "] * cols for _ in range(rows)]
        self.cy = self.cx = 0

    def put(self, ch):
        if self.cy < self.rows and self.cx < self.cols:
            self.grid[self.cy][self.cx] = ch
        self.cx += 1
        if self.cx >= self.cols:
            self.cx = 0
            self.cy = min(self.cy + 1, self.rows - 1)

    def text(self):
        return "\n".join("".join(r).rstrip() for r in self.grid)


def feed(screen, data):
    i = 0
    n = len(data)
    while i < n:
        c = data[i]
        if c == "\x1b":
            m = re.match(r"\x1b\[([0-9;?]*)([a-zA-Z])", data[i:])
            if m:
                params, cmd = m.group(1), m.group(2)
                nums = [int(p) for p in params.split(";") if p.isdigit()]
                if cmd == "H":
                    screen.cy = (nums[0] - 1) if len(nums) > 0 else 0
                    screen.cx = (nums[1] - 1) if len(nums) > 1 else 0
                elif cmd == "J":
                    screen.grid = [[" "] * screen.cols for _ in range(screen.rows)]
                    screen.cy = screen.cx = 0
                elif cmd == "K":
                    if screen.cy < screen.rows:
                        for x in range(screen.cx, screen.cols):
                            screen.grid[screen.cy][x] = " "
                elif cmd == "C":
                    screen.cx = min(screen.cx + (nums[0] if nums else 1), screen.cols - 1)
                i += m.end()
                continue
            m = re.match(r"\x1b\][^\x07]*\x07", data[i:])
            if m:
                i += m.end()
                continue
            i += 1
            continue
        if c == "\r":
            screen.cx = 0
        elif c == "\n":
            screen.cy = min(screen.cy + 1, screen.rows - 1)
        elif c == "\b":
            screen.cx = max(0, screen.cx - 1)
        else:
            screen.put(c)
        i += 1


def main():
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm-256color"
        os.execv(BIN, [BIN])

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    screen = Screen(ROWS, COLS)
    raw = b""

    def pump(seconds):
        nonlocal raw
        end = time.time() + seconds
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    return
                if not chunk:
                    return
                raw += chunk
                feed(screen, chunk.decode("utf-8", "replace"))

    pump(0.8)
    for ch in KEYS:
        os.write(fd, ch.encode())
        pump(0.3)
    pump(0.4)

    try:
        os.close(fd)
    except OSError:
        pass
    try:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    except (ProcessLookupError, ChildProcessError):
        pass

    print(screen.text())


if __name__ == "__main__":
    main()
