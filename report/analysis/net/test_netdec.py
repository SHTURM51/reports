"""Sanity checks for netdec.py outputs (run: python -I net/test_netdec.py from analysis/, after netdec.py). Static only."""
import os, re
here = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'out')
g = [l.rstrip('\n').split('\t')[2] for l in open(os.path.join(here, 'get-decoded.txt'))]
assert len(g) >= 100 and len(set(g)) == 1 and g[0].startswith('PKT2:'), 'GET plaintext must be identical for every domain'
p = open(os.path.join(here, 'post-decoded.tsv'), encoding='utf-8').read()
assert 'Vault Recovery' in p and 'Clipboard' in p and 'Chromium Recovery' in p
t = open(os.path.join(here, 'c2-table.tsv')).read().splitlines()
assert len(t) == 66 and 'www.nextworkflow.de' in t[-1] and 'www.zesk2rfq.lol\t/zx1v/' in t[16].replace('\t', '\t')
print('OK')
