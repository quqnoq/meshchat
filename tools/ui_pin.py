import re, subprocess, time, sys
def sh(*a): return subprocess.run(['adb', *a], capture_output=True, text=True).stdout
def dump():
    sh('shell', 'uiautomator', 'dump', '/sdcard/u.xml')
    return sh('shell', 'cat', '/sdcard/u.xml')
def find(text):
    for n in re.findall(r'<node [^>]*>', dump()):
        if f'text="{text}"' in n:
            a, b, c, d = map(int, re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', n).groups())
            return (a + c) // 2, (b + d) // 2
def tap(text, swipes=4):
    for _ in range(swipes):
        p = find(text)
        if p:
            sh('shell', 'input', 'tap', str(p[0]), str(p[1])); time.sleep(3); return True
        sh('shell', 'input', 'swipe', '500', '1500', '500', '500', '300'); time.sleep(1)
    print('NOT FOUND', text, re.findall(r'text="([^"]+)"', dump())); return False
sh('logcat', '-c')
sh('shell', 'am', 'start', '-W', '-n', 'com.example.meshchat/.MainActivity'); time.sleep(10)
ok = tap('⋮') and tap('PIN')
print('SCREEN', re.findall(r'text="([^"]+)"', dump()))
ok = ok and tap('SCAN KODE TEMAN', 2)
time.sleep(8)
print('AFTER SCAN', re.findall(r'text="([^"]+)"', dump()))
log = sh('logcat', '-d', '-b', 'crash')
print('PID', sh('shell', 'pidof', 'com.example.meshchat').strip() or 'DEAD')
print('CRASHLOG\n' + log[:8000])
sys.exit(0 if ok and not log.strip() else 1)
