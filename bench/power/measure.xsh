#!/usr/bin/env xonsh
import csv
import os
import re
import shlex
import shutil
import sys
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import fmean
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parent
repo = root.parent.parent
sys.path.insert(0, str(repo.parent / 'joulock-holmes'))
from joulock_holmes import measure

repetitions = 5
periods = 0


def workload(output, operation):
    log = (output / 'benchmark.log').read_text()
    fields = dict(field.split('=') for field in re.search(rf'zk-BAN {operation}: (.*)', log)[1].split())
    verified = {
        'sync': f'verified_proofs={fields["measured_periods"]}',
        'auth': 'verified_signatures=1',
        'update': 'verified_requests=1',
    }[operation]
    if f'{verified} phase=done' not in log:
        raise ValueError('Measured proofs were not verified')
    full_periods = int(fields['T']) * (2 if operation == 'auth' else 1)
    return dict(operation=operation) | fields | dict(scope='full' if int(fields['measured_periods']) == full_periods else 'partial')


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
    setup = ![@error_ignore xonsh -DXONSH_SUBPROC_CMD_RAISE_ERROR=False @(str(runner)) --yes @(command) 2>&1]
(output / 'setup.log').write_text(setup.out)
if setup.returncode:
    raise RuntimeError(f'sync-run setup failed with exit code {setup.returncode}')
rows = []
averages = []
with (repo / 'bench/settings.csv').open() as stream:
    settings = list(csv.DictReader(stream))
for setting in settings:
    service, d, e = (setting[key].strip() for key in ('service', 'D', 'E'))
    for operation in ('sync', 'auth', 'update'):
        samples = []
        for run in range(1, repetitions + 1):
            case = output / f'{service}-D{d}-E{e}-K5-{operation}-run{run}'
            print(f'Measuring {operation} service={service} D={d} E={e} K=5 run={run}/{repetitions} periods={periods or "all"}', flush=True)
            command = shlex.join([f'./power/{operation}-power', '-service', service, '-d', d, '-e', e, '-periods', str(periods)])
            row = measure(case, command, serial='53171FDAP0005T', model='Pixel 9 Pro')
            fields = workload(case, operation)
            samples.append(row)
            rows.append(fields | row | dict(run=run))
            print(rows[-1], flush=True)
        averages.append(fields | dict(runs=len(samples)) | {
            metric: fmean(float(sample[metric]) for sample in samples)
            for metric in ('duration_s', 'energy_mj', 'avg_power_mw')
        })
for name, results in (('summary.csv', rows), ('averages.csv', averages)):
    with (output / name).open('w') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(key for row in results for key in row)))
        writer.writeheader()
        writer.writerows(results)
print('Averages:', flush=True)
for average in averages:
    print(average, flush=True)
