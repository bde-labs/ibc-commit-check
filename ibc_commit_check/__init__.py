"""Offline checks for synthetic IBC packet commitments."""
import hashlib
import json
import re
import struct
from typing import Any, Dict, List, Optional

MAX_UINT = (1 << 64) - 1
MAX_SIZE = 262144
NS = 1000000000
UNIVERSAL_ERROR_ACK = hashlib.sha256(b'UNIVERSAL_ERROR_ACKNOWLEDGEMENT').digest()
IBC_ID_RE = re.compile(r'[A-Za-z0-9._+\-#\[\]<>]+')


def _valid_ibc_id(value: str, min_len: int, max_len: int) -> bool:
    return min_len <= len(value) <= max_len and IBC_ID_RE.fullmatch(value) is not None


def digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def be(n: int) -> bytes:
    return struct.pack('>Q', n)


def parse(text: str) -> Any:
    def pairs(items: List[Any]) -> Dict[str, Any]:
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate key: ' + key)
            result[key] = value
        return result
    def constant(value: str) -> None:
        raise ValueError('invalid constant: ' + value)
    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def validate(root: Any) -> Dict[str, Any]:
    def fail(message: str) -> None:
        raise ValueError(message)
    def obj(value: Any, required: Any, optional: Any = ()) -> None:
        if not isinstance(value, dict) or not set(required) <= value.keys() or set(value) - set(required) - set(optional):
            fail('invalid object keys')
    def uint(value: Any) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_UINT:
            fail('invalid uint64')
    def string(value: Any) -> None:
        if not isinstance(value, str):
            fail('expected string')
    def hexb(value: Any, commitment: bool = False) -> None:
        string(value)
        if (commitment and len(value) != 64) or len(value) % 2 or not re.fullmatch(r'[0-9a-fA-F]*', value):
            fail('invalid hex')
    def height(value: Any) -> None:
        obj(value, ('revision_number', 'revision_height'))
        uint(value['revision_number']); uint(value['revision_height'])
    obj(root, ('packets',))
    if not isinstance(root['packets'], list): fail('packets must be a list')
    for p in root['packets']:
        if not isinstance(p, dict): fail('packet must be an object')
        version = p.get('version')
        if version == 'v1':
            obj(p, ('id', 'version', 'sequence', 'timeout_height', 'timeout_timestamp_ns', 'data_hex', 'source_port', 'source_channel', 'destination_port', 'destination_channel'), ('stated_commitment', 'events'))
            height(p['timeout_height']); uint(p['timeout_timestamp_ns']); hexb(p['data_hex'])
            for key in ('source_port', 'source_channel', 'destination_port', 'destination_channel'):
                string(p[key])
        elif version == 'v2':
            obj(p, ('id', 'version', 'sequence', 'source_client', 'destination_client', 'timeout_timestamp_s', 'payloads'), ('stated_commitment', 'events', 'ack'))
            string(p['source_client']); string(p['destination_client']); uint(p['timeout_timestamp_s'])
            if not isinstance(p['payloads'], list): fail('payloads must be a list')
            for payload in p['payloads']:
                obj(payload, ('source_port', 'destination_port', 'version', 'encoding', 'value_hex'))
                for key in ('source_port', 'destination_port', 'version', 'encoding'): string(payload[key])
                hexb(payload['value_hex'])
            if 'ack' in p:
                ack = p['ack']; obj(ack, ('app_acknowledgements_hex',), ('stated_commitment',))
                entries = ack['app_acknowledgements_hex']
                if not isinstance(entries, list) or not entries: fail('acknowledgements must be a non-empty list')
                for entry in entries:
                    hexb(entry)
                    if not entry: fail('acknowledgement entry must be non-empty')
                if 'stated_commitment' in ack: hexb(ack['stated_commitment'], True)
        else: fail('invalid packet version')
        string(p['id'])
        if not re.fullmatch(r'[A-Za-z0-9._-]+', p['id']): fail('invalid packet id')
        uint(p['sequence'])
        if 'stated_commitment' in p: hexb(p['stated_commitment'], True)
        events = p.get('events', [])
        if not isinstance(events, list): fail('events must be a list')
        contexts = {('v2','send'): ('block_time_s','client_latest_timestamp_ns'), ('v2','recv'): ('block_time_s',), ('v2','timeout'): ('proof_timestamp_ns',), ('v1','send'): ('latest_height','latest_timestamp_ns'), ('v1','recv'): ('block_height','block_time_ns'), ('v1','timeout'): ('proof_height','proof_timestamp_ns')}
        for event in events:
            if not isinstance(event, dict): fail('invalid event')
            kind = event.get('type'); stated = event.get('stated')
            if not isinstance(kind, str) or (version, kind) not in contexts or stated not in ('accepted','rejected'): fail('invalid event verdict or type')
            fields = contexts[(version, kind)]; obj(event, ('type', 'stated') + fields)
            for key in fields:
                if key.endswith('height'): height(event[key])
                else: uint(event[key])
    return root


def packet_commitment(p: Dict[str, Any], timeout: Optional[int] = None, payloads: Optional[List[Dict[str, Any]]] = None, prefix: bool = True, raw: bool = False) -> str:
    if p['version'] == 'v1':
        h = p['timeout_height']; data = bytes.fromhex(p['data_hex'])
        return digest(be(p['timeout_timestamp_ns']) + be(h['revision_number']) + be(h['revision_height']) + (data if raw else digest(data))).hex()
    if timeout is None: timeout = p['timeout_timestamp_s']
    if payloads is None: payloads = p['payloads']
    hashes = []
    for item in payloads:
        parts = [item[k].encode('utf-8') for k in ('source_port', 'destination_port', 'version', 'encoding')]
        parts.append(bytes.fromhex(item['value_hex']))
        hashes.append(digest(b''.join(digest(x) for x in parts)))
    return digest((b'\x02' if prefix else b'') + digest(p['destination_client'].encode('utf-8')) + digest(be(timeout)) + digest(b''.join(hashes))).hex()


def ack_commitment(entries: List[str]) -> str:
    return digest(b'\x02' + b''.join(digest(bytes.fromhex(x)) for x in entries)).hex()


def check_packet(p: Dict[str, Any], filename: str) -> List[Dict[str, Any]]:
    findings = []
    def add(check: str, severity: str, message: str, expected: Any, stated: Any, hint: Optional[str] = None) -> None:
        findings.append(dict(file=filename, packet_id=p['id'], check_id=check, severity=severity, message=message, expected=str(expected), stated=str(stated), hint=hint))
    def basic(label: str, expected: Any, stated: Any) -> None:
        add('basic', 'error', f'{label} (expected {expected}, stated {stated})', expected, stated)
    if p['sequence'] == 0: basic('sequence', '> 0', 0)
    if p['version'] == 'v1':
        for key in ('source_port', 'destination_port'):
            if not _valid_ibc_id(p[key], 2, 128):
                basic(key, 'valid IBC port identifier (2-128 chars)', repr(p[key]))
        for key in ('source_channel', 'destination_channel'):
            if not _valid_ibc_id(p[key], 8, 64):
                basic(key, 'valid IBC channel identifier (8-64 chars)', repr(p[key]))
        h = p['timeout_height']
        if h['revision_number'] == h['revision_height'] == p['timeout_timestamp_ns'] == 0: basic('timeout', 'nonzero height or timestamp', 'zero height and timestamp')
        size = len(bytes.fromhex(p['data_hex']))
        if size == 0: basic('data size', '> 0', size)
        if size > MAX_SIZE: basic('data size', f'<= {MAX_SIZE}', size)
    else:
        if p['timeout_timestamp_s'] == 0: basic('timeout timestamp', '> 0', 0)
        for key in ('source_client', 'destination_client'):
            if not _valid_ibc_id(p[key], 8, 64):
                basic(key, 'valid IBC client identifier (8-64 chars)', repr(p[key]))
        if not p['payloads']: basic('payload count', '> 0', 0)
        size = 0
        for i, item in enumerate(p['payloads']):
            for key in ('source_port', 'destination_port'):
                if not _valid_ibc_id(item[key], 2, 128):
                    basic(f'payload[{i}] {key}', 'valid IBC port identifier (2-128 chars)', repr(item[key]))
            for key in ('version', 'encoding'):
                if not item[key].strip(): basic(f'payload[{i}] {key}', 'nonblank', repr(item[key]))
            n = len(bytes.fromhex(item['value_hex'])); size += n
            if not n: basic(f'payload[{i}] value size', '> 0', n)
        if size > MAX_SIZE: basic('payload size', f'<= {MAX_SIZE}', size)
    if 'stated_commitment' in p:
        expected = packet_commitment(p); stated = p['stated_commitment'].lower(); hint = None
        if stated != expected:
            if p['version'] == 'v1':
                if packet_commitment(p, raw=True) == stated: hint = 'data-not-prehashed'
            else:
                t = p['timeout_timestamp_s']
                if len(p['payloads']) >= 2 and packet_commitment(p, payloads=list(reversed(p['payloads']))) == stated: hint = 'payload-order'
                elif (t * NS <= MAX_UINT and packet_commitment(p, timeout=t * NS) == stated) or (t >= NS and packet_commitment(p, timeout=t // NS) == stated): hint = 'timeout-unit'
                elif packet_commitment(p, prefix=False) == stated: hint = 'no-prefix'
            message = f'commitment mismatch (expected {expected}, stated {stated})'
            if hint: message += f'; hint={hint}'
            add('commitment', 'error', message, expected, stated, hint)
    if p['version'] == 'v2' and 'ack' in p:
        ack = p['ack']; entries = ack['app_acknowledgements_hex']; expected = ack_commitment(entries)
        if 'stated_commitment' in ack and ack['stated_commitment'].lower() != expected:
            stated = ack['stated_commitment'].lower()
            add('ack-commitment', 'error', f'ack commitment mismatch (expected {expected}, stated {stated})', expected, stated)
        if any(bytes.fromhex(entry) == UNIVERSAL_ERROR_ACK for entry in entries):
            if len(entries) != 1:
                add('ack-commitment', 'error', f'universal error acknowledgement must be the sole entry (expected 1, stated {len(entries)})', 1, len(entries))
            else:
                add('ack-commitment', 'info', 'universal error acknowledgement (expected universal error acknowledgement, observed universal error acknowledgement)', 'universal error acknowledgement', 'universal error acknowledgement')
        elif len(entries) != len(p['payloads']):
            add('ack-commitment', 'error', f'acknowledgement entry count must match payload count (expected {len(p["payloads"])}, stated {len(entries)})', len(p['payloads']), len(entries))
    def ht(h: Dict[str, int]) -> tuple: return (h['revision_number'], h['revision_height'])
    for i, e in enumerate(p.get('events', [])):
        kind = e['type']
        if p['version'] == 'v2':
            t = p['timeout_timestamp_s']
            if kind == 'send':
                if t <= e['block_time_s']: verdict, rule = 'rejected', 'timeout_s <= block_time_s'
                elif t > e['block_time_s'] + 86400: verdict, rule = 'rejected', 'timeout_s > block_time_s + 86400'
                elif e['client_latest_timestamp_ns'] // NS >= t: verdict, rule = 'rejected', 'client_latest_timestamp_ns // 1000000000 >= timeout_s'
                else: verdict, rule = 'accepted', 'send timeout conditions pass'
            elif kind == 'recv':
                verdict = 'rejected' if e['block_time_s'] >= t else 'accepted'; rule = 'block_time_s >= timeout_s'
            else:
                verdict = 'accepted' if e['proof_timestamp_ns'] // NS >= t else 'rejected'; rule = 'proof_timestamp_ns // 1000000000 >= timeout_s'
        else:
            height_key, time_key = {'send': ('latest_height', 'latest_timestamp_ns'), 'recv': ('block_height', 'block_time_ns'), 'timeout': ('proof_height', 'proof_timestamp_ns')}[kind]
            timeout_height = ht(p['timeout_height']); observed_height = ht(e[height_key])
            elapsed = (timeout_height != (0, 0) and observed_height >= timeout_height) or (p['timeout_timestamp_ns'] != 0 and e[time_key] >= p['timeout_timestamp_ns'])
            verdict = ('accepted' if elapsed else 'rejected') if kind == 'timeout' else ('rejected' if elapsed else 'accepted')
            rule = 'timeout height or timestamp elapsed'
            if kind == 'send' and timeout_height != (0, 0) and timeout_height[0] > observed_height[0]:
                expected = f'revision <= {observed_height[0]}'; stated = str(timeout_height[0])
                add('timeouts', 'warning', f'v1 send event[{i}] future revision (expected {expected}, stated {stated}; unreleased future-revision rule)', expected, stated)
        if verdict != e['stated']:
            add('timeouts', 'error', f"{p['version']} {kind} event[{i}] verdict mismatch (expected {verdict}, stated {e['stated']}; rule: {rule})", verdict, e['stated'])
    return findings
