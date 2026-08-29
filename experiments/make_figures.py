import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import os
import csv
import subprocess
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
HERE = os.path.dirname(__file__)
DATA = os.path.join(HERE, '..', 'data')
FIG = os.path.join(HERE, '..', 'figures')
os.makedirs(FIG, exist_ok=True)
plt.rcParams.update({'font.size': 9, 'font.family': 'serif', 'axes.grid': True, 'grid.alpha': 0.3, 'grid.linestyle': ':', 'figure.dpi': 150, 'lines.linewidth': 1.6, 'lines.markersize': 4.5})
C = ['#1b3a6b', '#b3202c', '#237a3a', '#8a5a00', '#4b2e83']

def load(name):
    with open(os.path.join(DATA, name)) as f:
        return list(csv.DictReader(f))

def save(fig, base):
    eps = os.path.join(FIG, base + '.eps')
    pdf = os.path.join(FIG, base + '.pdf')
    fig.savefig(eps, format='eps', bbox_inches='tight', pad_inches=0.02)
    fig.savefig(pdf, format='pdf', bbox_inches='tight', pad_inches=0.02)
    plt.close(fig)
    print('wrote', base + '.eps/.pdf')

def fig_size():
    rows = load('e_size.csv')
    n = [int(r['n_voters']) for r in rows]
    hv = [float(r['honest_verify_ms']) for r in rows]
    ac = [float(r['attack_construct_ms']) for r in rows]
    fig, ax = plt.subplots(figsize=(3.3, 2.3))
    ax.plot(n, hv, 'o-', color=C[0], label='honest board verification')
    ax.plot(n, ac, 's-', color=C[1], label='adversary ballot construction')
    ax.set_xscale('log', base=2)
    ax.set_yscale('log')
    ax.set_xlabel('number of ballots on the board')
    ax.set_ylabel('wall-clock time (ms)')
    ax.legend(loc='center left', framealpha=0.9, fontsize=7.5)
    save(fig, 'fig_size')

def fig_forge():
    rows = load('e_forge_R.csv')
    R = [int(r['R']) for r in rows]
    t = [float(r['forge_ms']) for r in rows]
    sz = [int(r['proof_bytes']) / 1024.0 for r in rows]
    fig, ax = plt.subplots(figsize=(3.3, 2.3))
    ax.plot(R, t, 'o-', color=C[0], label='forgery time (ms)')
    ax.set_xlabel('range bound $R$ (option selection limit)')
    ax.set_ylabel('forgery time (ms)', color=C[0])
    ax.tick_params(axis='y', labelcolor=C[0])
    ax2 = ax.twinx()
    ax2.plot(R, sz, 's--', color=C[1], label='forged proof size (KiB)')
    ax2.set_ylabel('forged proof size (KiB)', color=C[1])
    ax2.tick_params(axis='y', labelcolor=C[1])
    ax2.grid(False)
    save(fig, 'fig_forge')

def fig_recovery():
    rows = load('e_recovery.csv')
    q = [int(r['queries']) for r in rows]
    bits = [int(r['recovered_bits']) for r in rows]
    ms = [float(r['cum_ms']) for r in rows]
    qbits = int(rows[0]['q_bits'])
    full_idx = next((i for i, r in enumerate(rows) if r['full'] == '1'))
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    ax.plot(q, bits, 'o-', color=C[0], label='key bits recovered')
    ax.axhline(qbits, color=C[2], ls='--', lw=1.1, label=f'$\\log_2 q = {qbits}$ (full key)')
    ax.axvline(q[full_idx], color=C[3], ls=':', lw=1.1)
    ax.set_xlabel('confinement queries (small prime powers used)')
    ax.set_ylabel('key bits recovered', color=C[0])
    ax.tick_params(axis='y', labelcolor=C[0])
    ax2 = ax.twinx()
    ax2.plot(q, ms, 's--', color=C[1], label='cumulative time (ms)')
    ax2.set_ylabel('cumulative time (ms)', color=C[1])
    ax2.tick_params(axis='y', labelcolor=C[1])
    ax2.grid(False)
    lines, labels = ax.get_legend_handles_labels()
    l2, la2 = ax2.get_legend_handles_labels()
    ax.legend(lines + l2, labels + la2, loc='upper left', fontsize=6.6, framealpha=0.9)
    save(fig, 'fig_recovery')

def fig_advantage():
    rows = load('e_advantage.csv')
    names = [r['attack'] for r in rows]
    av = [float(r['adv_vuln']) for r in rows]
    ap = [float(r['adv_patched']) for r in rows]
    import numpy as np
    x = np.arange(len(names))
    w = 0.38
    fig, ax = plt.subplots(figsize=(3.3, 2.3))
    ax.bar(x - w / 2, av, w, color=C[1], label='unpatched ElectionGuard')
    ax.bar(x + w / 2, ap, w, color=C[0], label='with proposed fixes')
    ax.set_xticks(x)
    ax.set_xticklabels(names)
    ax.set_ylabel('BPRIV advantage')
    ax.set_ylim(0, 1.08)
    ax.legend(loc='center right', fontsize=7.2, framealpha=0.9)
    save(fig, 'fig_advantage')

def fig_dedup():
    rows = load('e_dedup.csv')
    import numpy as np
    names = [r['attack'] for r in rows]
    a0 = [float(r['adv_no_weeding']) for r in rows]
    a1 = [float(r['adv_ciphertext_weeding']) for r in rows]
    x = np.arange(len(names))
    w = 0.38
    fig, ax = plt.subplots(figsize=(2.6, 2.3))
    ax.bar(x - w / 2, a0, w, color=C[0], label='no weeding')
    ax.bar(x + w / 2, a1, w, color=C[1], label='ciphertext weeding')
    ax.set_xticks(x)
    ax.set_xticklabels(names)
    ax.set_ylabel('BPRIV advantage')
    ax.set_ylim(0, 1.08)
    ax.legend(loc='center', fontsize=7.2, framealpha=0.9)
    save(fig, 'fig_dedup')
if __name__ == '__main__':
    import sys
    fig_size()
    fig_forge()
    fig_recovery()
    fig_dedup()
    if os.path.exists(os.path.join(DATA, 'e_advantage.csv')):
        fig_advantage()
    else:
        print('e_advantage.csv not ready; skipping fig_advantage')
