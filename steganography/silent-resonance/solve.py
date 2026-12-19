# Usage: python3 solve_ch1_fsk.py auditorium_ambient.wav
import wave, sys, numpy as np
w = wave.open(sys.argv[1]); sr = w.getframerate()
x = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16).astype(float)
t = np.arange(len(x)) / sr
def env(f0, win=48):                       # mix to baseband, low-pass, magnitude
    z = x * np.exp(-2j * np.pi * f0 * t)
    return np.abs(np.convolve(z, np.ones(win) / win, 'same'))
a, b = env(19000), env(20000)              # 19 kHz = 0, 20 kHz = 1
d = (b > a).astype(int); act = (a + b) > 0.3 * np.max(a + b)
s = np.argmax(act); e = len(act) - np.argmax(act[::-1])
N = 960                                    # samples per bit (20 ms, 50 baud)
d = d[s:e]
bits = ''.join(str(d[i*N + N//2]) for i in range(len(d)//N))
print(bytes(int(bits[i:i+8], 2) for i in range(0, len(bits) - 7, 8)))
