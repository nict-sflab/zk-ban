#!/usr/bin/env xonsh
import csv
import os
import re
import shutil
import sys
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parent
repo = root.parent.parent
sys.path.insert(0, str(repo.parent / 'joulock-holmes'))
from joulock_holmes import measure

ds = (1, 90)
periods = 0


def workload(output):
    log = (output / 'benchmark.log').read_text()
    fields = dict(field.split('=') for field in re.search(r'zk-BAN sync: (.*)', log)[1].split())
    if f'verified_proofs={fields["measured_periods"]} phase=done' not in log:
        raise ValueError('Measured proofs were not verified')
    return fields | dict(scope='full' if fields['measured_periods'] == fields['T'] else 'partial')


stamp = datetime.now(timezone(timedelta(hours=9))).strftime('%Y%m%d-%H%M%S')
output = root / 'results' / f'{stamp}-zkban'
output.mkdir(parents=True)
print(f'results: {output}', flush=True)
archive = output / 'source.tar.gz'
with tarfile.open(archive, 'w:gz') as tar:
    for name in $(git -C @(str(repo)) ls-files --cached --others --exclude-standard -- '*.go' go.mod go.sum bench/settings.csv bench/power/measure.xsh bench/power/setup.sh bench/power/shell.nix).splitlines():
        tar.add(repo / name, arcname=f'zk-ban/{name}')
    for path in sorted((repo.parent / 'linkg16').iterdir()):
        if path.suffix == '.go' or path.name in ('go.mod', 'go.sum'):
            tar.add(path, arcname=f'linkg16/{path.name}')
os.chdir(root.parent)
runner = repo.parent / 'sync-run/run.xsh'
with TemporaryDirectory(prefix='source-', dir=root) as staging:
    source = Path(staging) / archive.name
    shutil.copyfile(archive, source)
    command = f'set -e\ntar -xzf {source.relative_to(root.parent).as_posix()} -C ../.. linkg16\nsh power/setup.sh'
    setup = ![@error_ignore xonsh -DXONSH_SUBPROC_CMD_RAISE_ERROR=False @(str(runner)) @(command) 2>&1]
(output / 'setup.log').write_text(setup.out)
if setup.returncode:
    raise RuntimeError(f'sync-run setup failed with exit code {setup.returncode}')
rows = []
for d in ds:
    case = output / f'D{d}-K5'
    print(f'Measuring D={d} K=5 periods={periods or "all"}', flush=True)
    command = f'./power/sync-power -d {d} -periods {periods}'
    row = measure(case, command, serial='53171FDAP0005T', model='Pixel 9 Pro')
    rows.append(workload(case) | row)
    print(rows[-1], flush=True)
with (output / 'summary.csv').open('w') as stream:
    writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
