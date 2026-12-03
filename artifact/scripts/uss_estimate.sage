# Body and header lattice estimates for the USS paper.
# Default cost model is the estimator's MATZOV model.
# Algorithms that the paper says were not obtained are denied.
# Run with ESTIMATOR_ROOT pointing at the lattice-estimator checkout.
import os
import sys

sys.path.insert(0, os.environ.get("ESTIMATOR_ROOT", "."))

from estimator import *
from estimator.reduction import RC
from estimator.conf import red_cost_model

print("cost_model", red_cost_model, flush=True)
print("OMP_NUM_THREADS", os.environ.get("OMP_NUM_THREADS", "<unset>"), flush=True)
print("sage", version(), flush=True)

DENY = ("arora-gb", "bkw", "bdd_mitm_hybrid")

def show(tag, params, cost_model=red_cost_model):
    print("BEGIN", tag, flush=True)
    print(params, flush=True)
    print("normalized", params.normalize(), flush=True)
    LWE.estimate(params, red_cost_model=cost_model, deny_list=DENY, jobs=1)
    print("END", tag, flush=True)

q = 998244353
body = LWE.Parameters(
    n=1024,
    q=q,
    Xs=ND.UniformMod(q),
    Xe=ND.UniformMod(q // 2^16),
    m=2^20,
    tag="body",
)
show("body-m2^20", body)

Q = ZZ(2)^256 - 2719743
for N in (1024, 2048, 4096, 8192, 16384):
    for mult in (1, 2):
        hdr = LWE.Parameters(
            n=N,
            q=Q,
            Xs=ND.UniformMod(3),
            Xe=ND.UniformMod(3),
            m=mult * N,
            tag="header-%d-x%d" % (N, mult),
        )
        show("header-N%d-m%dN" % (N, mult), hdr)

hdr321 = LWE.Parameters(
    n=16384,
    q=Q,
    Xs=ND.UniformMod(3),
    Xe=ND.UniformMod(3),
    m=321 * 16384,
    tag="header-321",
)
show("header-N16384-m321N", hdr321)

print("BEGIN adps16-usvp-N16384-mN", flush=True)
hdr1 = LWE.Parameters(
    n=16384, q=Q, Xs=ND.UniformMod(3), Xe=ND.UniformMod(3), m=16384, tag="adps"
)
print(LWE.primal_usvp(hdr1.normalize(), red_cost_model=RC.ADPS16), flush=True)
print("END adps16-usvp-N16384-mN", flush=True)
