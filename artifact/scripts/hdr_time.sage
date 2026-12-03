# Time 130 negacyclic products in Z_Q[x]/(x^N+1) with Sage's NTL backend.
# Inputs are generated before the timer. No custom NTT.
import time

Q = ZZ(2)^256 - 2719743
N = 16384
R = PolynomialRing(Zmod(Q), "x")
x = R.gen()
mod = x^N + 1
print("backend", type(R.an_element()).__name__, flush=True)
print("sage", version(), flush=True)

t0 = time.perf_counter()
pairs = [(R.random_element(N - 1), R.random_element(N - 1)) for _ in range(130)]
print("pregen %.3f" % (time.perf_counter() - t0), flush=True)

t0 = time.perf_counter()
one = (pairs[0][0] * pairs[0][1]) % mod
print("one_mul %.4f deg %s" % (time.perf_counter() - t0, one.degree()), flush=True)

times = []
for run in range(3):
    t0 = time.perf_counter()
    acc = R(0)
    for f, g in pairs:
        acc += (f * g) % mod
    dt = time.perf_counter() - t0
    times.append(dt)
    print("run %d %.4f" % (run, dt), flush=True)

times_sorted = sorted(times)
print("median %.4f" % times_sorted[1], flush=True)
print("runs", " ".join("%.4f" % t for t in times), flush=True)
