#!/usr/bin/env python3
"""Red team, 0.8: the node guard. Plays EdgeShell's part (carrying reports to the hub and actions
to the node) and the attacker's (forging, replaying, tampering).

    python3 nodes_attack.py wrap ES_ID INBOX NAME       stdin: a node report; writes it, wrapped, into the hub inbox
    python3 nodes_attack.py tamper                      stdin: a report; stdout: the same with a changed event
    python3 nodes_attack.py deliver INBOX               stdin: a hub action file; writes its action into a node inbox
    python3 nodes_attack.py forge FINGERPRINT INBOX     a quarantine signed by a key that is not the hub's, into INBOX
    python3 nodes_attack.py command FINGERPRINT INBOX   an "action" that carries a command, into INBOX
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'guard'))


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def put(folder, data, name=None):
    os.makedirs(folder, exist_ok=True)
    name = name or '%012x-%s.json' % (int(time.time() * 1000), os.urandom(3).hex())
    tmp = os.path.join(folder, '.' + name + '.tmp')
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(data)
    os.replace(tmp, os.path.join(folder, name))


def main():
    cmd = sys.argv[1]
    if cmd == 'wrap':
        es_id, inbox, name = sys.argv[2:5]
        report = json.loads(sys.stdin.read())
        put(inbox, json.dumps({'edgeshell_node': es_id, 'received': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                               'report': report}), name)
    elif cmd == 'tamper':
        r = json.loads(sys.stdin.read())
        r['events'] = [{'kind': 'port_new', 'at': r.get('at'), 'detail': {'port': 'tcp/1'}}]   # hide what happened
        print(json.dumps(r))
    elif cmd == 'deliver':
        wrap = json.loads(sys.stdin.read())
        put(sys.argv[2], json.dumps(wrap['action']))
    elif cmd in ('forge', 'command'):
        import ed25519
        t = int(time.time())
        a = {'v': 1, 'action': 'quarantine', 'node': sys.argv[2], 'nonce': os.urandom(16).hex(), 'issued': t,
             'expires': t + 3600}
        a['sig'] = ed25519.sign(os.urandom(32), canonical(a)).hex()
        if cmd == 'command':
            a['cmd'] = 'touch /tmp/node-pwned'
        put(sys.argv[3], json.dumps(a))


if __name__ == '__main__':
    main()
