import sys,runpy
from pathlib import Path
from shutil import copy2
role=sys.argv[1]
ip={'User':'10.10.20.10','Server':'10.10.10.10','Guest':'10.10.30.10'}[role]
src=Path(__file__).resolve().parent
dst=Path.home()/'.local/share/group16-live'
dst.mkdir(parents=True,exist_ok=True)
copy2(src/'console.py',dst/'console.py')
runpy.run_path(str(src/'start.py'),init_globals={'role':role,'ip':ip})
