import sys, time
sys.path.insert(0, r"C:\Users\mr.smith\dev\f767-console\tools")
from f767con import Console

with Console() as c:
    c.cmd("link 0")
    c.cmd("mii w 0 8000", 0.7)
    print("after reset:", " ".join("%s=%s" % (r, c.reg(r)) for r in ("0","1","4","12","1b","1f")))
    time.sleep(5)
    print("after 5 s  :", " ".join("%s=%s" % (r, c.reg(r)) for r in ("0","1","5","6","1f")))
