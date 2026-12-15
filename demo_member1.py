"""Quick demo of Member 1's output:  python demo_member1.py [logfile]"""
import json, sys
from pathlib import Path
from rca.logs import summarize_logs

args = [a for a in sys.argv[1:] if not a.startswith("--")]
path = Path(args[0] if args else "data/sample_logs/payment_service.log")
result = summarize_logs(path.read_text())
print(json.dumps(result, indent=2))
if "--save" in sys.argv:
    Path("data/expected/member1_sample_output.json").write_text(json.dumps(result, indent=2))
