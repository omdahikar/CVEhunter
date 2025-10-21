import sys
from pathlib import Path
import io

try:
    # Import the semgrep package entrypoint and call its main()
    from semgrep import main as sem_main
except Exception as e:
    print('import error', e)
    raise

sys.argv = [
    'semgrep',
    '--config',
    r'c:/Users/Administrator/Desktop/main projects/CVEHunterAI/semgrep_rules/simple_rules.yml',
    '--json',
    r'c:/Users/Administrator/Desktop/main projects/CVEHunterAI/example.php',
]

# Capture stdout/stderr to a file so PowerShell redirection issues don't hide output
out_path = Path(r'c:/Users/Administrator/Desktop/main projects/CVEHunterAI/semgrep_output.json')
buf = io.StringIO()
orig_stdout = sys.stdout
orig_stderr = sys.stderr
try:
    sys.stdout = buf
    sys.stderr = buf
    sem_main.main()
finally:
    sys.stdout = orig_stdout
    sys.stderr = orig_stderr
    out_path.write_text(buf.getvalue(), encoding='utf-8')
    print(f'Wrote semgrep output to: {out_path}')
