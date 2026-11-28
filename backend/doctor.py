"""Print which analyzers can run on this machine:  ./.venv/bin/python doctor.py"""
from steglab.analyzers import ordered

missing = 0
for a in ordered():
    ok, why = a.availability()
    print(f"  {'ok     ' if ok else 'MISSING'}  {a.id:<16} {'' if ok else why}")
    missing += not ok
print(f"\n{len(ordered()) - missing} of {len(ordered())} analyzers available." + ("" if not missing else "  Run ./setup.sh to install what's missing."))
