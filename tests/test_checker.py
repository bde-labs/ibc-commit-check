import contextlib
import copy
import io
import json
import unittest
from pathlib import Path
from ibc_commit_check import MAX_UINT, UNIVERSAL_ERROR_ACK, ack_commitment, check_packet, packet_commitment, parse, validate
from ibc_commit_check.__main__ import main


def samples():
    return json.loads(Path('samples/valid.json').read_text())['packets']


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try: code = main(list(args))
        except SystemExit as exc: code = exc.code
    return code, out.getvalue(), err.getvalue()


class CheckerTests(unittest.TestCase):
    def test_published_v2_packet_vector(self):
        self.assertEqual(packet_commitment(samples()[1]), 'a096722aa6534040a0efbdae05765132a7b223ad306d6512f3734821bd046505')

    def test_published_v2_ack_some_bytes_vector(self):
        self.assertEqual(ack_commitment([b'some bytes'.hex()]), 'f03b4667413e56aaf086663267913e525c442b56fa1af4fa3f3dab9f37044c5b')

    def test_published_v2_ack_universal_error_vector(self):
        self.assertEqual(ack_commitment([UNIVERSAL_ERROR_ACK.hex()]), 'e2fb30dfbf7abdeaca82d426534d2b3a9d5444dd2a87fa16d38b77ba1a13ced7')
        p = samples()[1]; p['ack'] = {'app_acknowledgements_hex':[UNIVERSAL_ERROR_ACK.hex()]}
        f = check_packet(p, 'x'); self.assertEqual([x['severity'] for x in f], ['info'])
        self.assertIn('universal error acknowledgement', f[0]['message'])
        p['ack'] = {'app_acknowledgements_hex': [UNIVERSAL_ERROR_ACK.hex(), b'extra'.hex()]}
        p['ack']['stated_commitment'] = ack_commitment(p['ack']['app_acknowledgements_hex'])
        f = check_packet(p, 'x')
        self.assertEqual([x['severity'] for x in f], ['error'])
        self.assertEqual(f[0]['check_id'], 'ack-commitment')

    def test_derived_v2_timeout_unit_hint_ns_to_s_and_s_to_ns(self):
        p = samples()[1]; p['stated_commitment'] = packet_commitment(p, timeout=p['timeout_timestamp_s'] * 1000000000)
        self.assertEqual(p['stated_commitment'], '24dabe4bfebadcee23a3ae40555a4a64dbb466001c0d93e667347131c828daf2')
        self.assertEqual(check_packet(p, 'x')[0]['hint'], 'timeout-unit')
        p['timeout_timestamp_s'] *= 1000000000; p['stated_commitment'] = packet_commitment(p, timeout=100)
        self.assertEqual(check_packet(p, 'x')[0]['hint'], 'timeout-unit')
        p['timeout_timestamp_s'] = 100; p['stated_commitment'] = packet_commitment(p, timeout=0)
        self.assertIsNone(check_packet(p, 'x')[0]['hint'])

    def test_derived_v2_no_prefix_hint(self):
        p = samples()[1]; p['stated_commitment'] = packet_commitment(p, prefix=False)
        self.assertEqual(p['stated_commitment'], 'ceff1b7e00691eacec00f8517117585bfcde199a07cec98a04258483768ee495')
        self.assertEqual(check_packet(p, 'x')[0]['hint'], 'no-prefix')

    def test_derived_v2_payload_order_hint(self):
        p = samples()[2]
        expected_forward = '4f756be1d203c7d8ff1f97cbd31ddb69e926553c9a8809c9a13233d593742e72'
        expected_reversed = '80e3c502e33e2eba53904937a4bf571507ddb10eccc2a364912f3ef61c34acab'
        self.assertEqual(packet_commitment(p), expected_forward)
        self.assertEqual(packet_commitment(p, payloads=list(reversed(p['payloads']))), expected_reversed)
        p['stated_commitment'] = expected_reversed
        self.assertEqual(check_packet(p, 'x')[0]['hint'], 'payload-order')

    def test_derived_v1_commitment_and_data_not_prehashed_hint(self):
        p = samples()[0]; original = packet_commitment(p)
        self.assertEqual(original, '3ea57b8099a2a7d1680effc34f3caf26b424f5803e07919134bd00440c05c5fa')
        p['sequence'] = 2
        p['source_port'] = 'other-port'; p['destination_port'] = 'other-port'
        p['source_channel'] = 'channel-8'; p['destination_channel'] = 'channel-9'
        self.assertEqual(packet_commitment(p), original)
        p['stated_commitment'] = packet_commitment(p, raw=True)
        self.assertEqual(p['stated_commitment'], 'c14920f16dbc493f83524898d35b3e1601b647649dc21d1969b5b704d9fa3400')
        self.assertEqual(check_packet(p, 'x')[0]['hint'], 'data-not-prehashed')

    def test_ack_commitment_mismatch_and_omitted_stated(self):
        p = samples()[1]; p['ack'] = {'app_acknowledgements_hex':[UNIVERSAL_ERROR_ACK.hex()], 'stated_commitment':'00'*32}
        self.assertEqual([f['severity'] for f in check_packet(p, 'x')], ['error','info'])
        del p['ack']['stated_commitment']; self.assertEqual([f['severity'] for f in check_packet(p, 'x')], ['info'])
        two = samples()[2]
        two['ack'] = {'app_acknowledgements_hex': [b'some bytes'.hex()], 'stated_commitment': ack_commitment([b'some bytes'.hex()])}
        f = check_packet(two, 'x')
        self.assertEqual([(x['check_id'], x['severity']) for x in f], [('ack-commitment', 'error')])
        two['ack'] = {'app_acknowledgements_hex': [UNIVERSAL_ERROR_ACK.hex()], 'stated_commitment': ack_commitment([UNIVERSAL_ERROR_ACK.hex()])}
        f = check_packet(two, 'x')
        self.assertEqual([(x['check_id'], x['severity']) for x in f], [('ack-commitment', 'info')])

    def test_basic_v1_boundaries(self):
        p = samples()[0]; p.pop('stated_commitment'); p['events'] = []
        p['data_hex'] = '00'*262144; self.assertFalse(check_packet(p,'x'))
        p['data_hex'] += '00'; self.assertEqual(len(check_packet(p,'x')), 1)
        p['data_hex'] = ''; p['sequence'] = 0; p['timeout_height'] = {'revision_number':0,'revision_height':0}; p['timeout_timestamp_ns'] = 0
        self.assertEqual(len(check_packet(p,'x')), 3)
        q = samples()[0]; q['events'] = []
        q['source_port'] = 'x'; q['destination_port'] = 'bad port'; q['source_channel'] = 'short'; q['destination_channel'] = ''
        self.assertEqual(len([f for f in check_packet(q, 'x') if f['check_id'] == 'basic' and f['severity'] == 'error']), 4)

    def test_basic_v2_boundaries(self):
        p = samples()[2]; p.pop('stated_commitment'); p['events'] = []
        for item in p['payloads']: item['value_hex'] = '00'*131072
        self.assertFalse(check_packet(p,'x'))
        p['payloads'][1]['value_hex'] += '00'; self.assertEqual(len(check_packet(p,'x')),1)
        p['payloads'][0].update(version='  ', encoding='\t', value_hex=''); p['sequence']=0; p['timeout_timestamp_s']=0
        self.assertEqual(len(check_packet(p,'x')),5)
        p.pop('ack', None); p['payloads'] = []; p['stated_commitment'] = packet_commitment(p)
        self.assertEqual(len(check_packet(p,'x')),3)
        q = samples()[1]; q['source_client'] = ''; q['destination_client'] = 'short'; q['payloads'][0]['source_port'] = 'bad port'; q['payloads'][0]['destination_port'] = 'x'
        q['stated_commitment'] = packet_commitment(q)
        errs = [f for f in check_packet(q, 'x') if f['check_id'] == 'basic' and f['severity'] == 'error']
        self.assertEqual(len(errs), 4)

    def test_v2_send_timeout_boundaries(self):
        p = samples()[1]; p.pop('stated_commitment')
        for timeout, block, latest, verdict in [(1000,1000,900000000000,'rejected'),(1001,1000,900000000000,'accepted'),(87400,1000,900000000000,'accepted'),(87401,1000,900000000000,'rejected'),(2000,1000,2000500000000,'rejected'),(2000,1000,1999999000000,'accepted'),(1700000001,1700000000,1700000000999999999,'accepted'),(MAX_UINT,MAX_UINT-1,0,'accepted')]:
            p['timeout_timestamp_s'] = timeout; p['events']=[{'type':'send','stated':verdict,'block_time_s':block,'client_latest_timestamp_ns':latest}]
            self.assertFalse(check_packet(p,'x'), (timeout,block))
            p['events'][0]['stated'] = 'accepted' if verdict == 'rejected' else 'rejected'; self.assertEqual(len(check_packet(p,'x')),1)

    def test_v2_recv_and_timeout_boundaries(self):
        p = samples()[1]; p.pop('stated_commitment'); p['timeout_timestamp_s']=100
        for kind, key, value, verdict in [('recv','block_time_s',100,'rejected'),('recv','block_time_s',99,'accepted'),('timeout','proof_timestamp_ns',99900000000,'rejected'),('timeout','proof_timestamp_ns',100000000000,'accepted'),('timeout','proof_timestamp_ns',100900000000,'accepted')]:
            p['events']=[{'type':kind,'stated':verdict,key:value}]; self.assertFalse(check_packet(p,'x'))
            p['events'][0]['stated'] = 'rejected' if verdict == 'accepted' else 'accepted'
            self.assertEqual(len(check_packet(p,'x')), 1)

    def test_v1_elapsed_height_and_timestamp_boundaries(self):
        p = samples()[0]; p.pop('stated_commitment'); p['timeout_timestamp_ns']=0
        for height, elapsed in [((1,99),False),((1,100),True),((2,1),True),((0,500),False)]:
            h = dict(revision_number=height[0],revision_height=height[1])
            for kind, hk, tk in [('send','latest_height','latest_timestamp_ns'),('recv','block_height','block_time_ns'),('timeout','proof_height','proof_timestamp_ns')]:
                verdict = ('accepted' if elapsed else 'rejected') if kind == 'timeout' else ('rejected' if elapsed else 'accepted')
                p['events']=[{'type':kind,'stated':verdict,hk:h,tk:0}]
                self.assertFalse([f for f in check_packet(p,'x') if f['severity']=='error'])
        p['timeout_height']={'revision_number':0,'revision_height':0}; p['timeout_timestamp_ns']=5000
        for timestamp, verdict in [(4999,'accepted'),(5000,'rejected')]:
            p['events']=[{'type':'recv','stated':verdict,'block_height':{'revision_number':0,'revision_height':0},'block_time_ns':timestamp}]
            self.assertFalse(check_packet(p,'x'))

        p['timeout_height'] = {'revision_number':1, 'revision_height':100}
        for height, timestamp, elapsed in [((1,99),4999,False), ((1,100),4999,True), ((1,99),5000,True)]:
            for kind, hk, tk in [('send','latest_height','latest_timestamp_ns'), ('recv','block_height','block_time_ns'), ('timeout','proof_height','proof_timestamp_ns')]:
                verdict = ('accepted' if elapsed else 'rejected') if kind == 'timeout' else ('rejected' if elapsed else 'accepted')
                p['events'] = [{'type':kind, 'stated':verdict, hk:{'revision_number':height[0], 'revision_height':height[1]}, tk:timestamp}]
                self.assertFalse([f for f in check_packet(p,'x') if f['severity'] == 'error'])
                p['events'][0]['stated'] = 'rejected' if verdict == 'accepted' else 'accepted'
                self.assertEqual(len([f for f in check_packet(p,'x') if f['severity'] == 'error']), 1)

    def test_v1_send_future_revision_warning(self):
        p = samples()[0]; p.pop('stated_commitment'); p['timeout_height']={'revision_number':2,'revision_height':10}
        p['events']=[{'type':'send','stated':'accepted','latest_height':{'revision_number':1,'revision_height':50},'latest_timestamp_ns':0}]
        self.assertEqual([f['severity'] for f in check_packet(p,'x')],['warning'])

    def test_exit2_cli_and_missing_options(self):
        for args in [(),('--bogus',),('--js','samples/valid.json'),('missing-file',),('samples',),('samples/valid.json','tests/fixtures/bad-json.json')]:
            code,out,err = run(*args); self.assertEqual(code,2); self.assertFalse(out); self.assertTrue(err)

    def test_exit2_json_and_schema_validation(self):
        for raw in ['{invalid','{"packets":NaN}','{"packets":Infinity}','{"packets":-Infinity}','{"packets":[],"packets":[]}']:
            with self.assertRaises(ValueError): parse(raw)
        p = samples()[1]
        variants = [{'packets':[], 'extra':1}, {}, {'packets':[dict(p,extra=1)]}, {'packets':[dict(p,id='bad:id')]}, {'packets':[dict(p,sequence=True)]}, {'packets':[dict(p,sequence=-1)]}, {'packets':[dict(p,sequence=MAX_UINT+1)]}, {'packets':[dict(p,sequence=1.5)]}, {'packets':[dict(p,version='v3')]}, {'packets':[dict(p,stated_commitment='f'*63)]}, {'packets':[dict(p,ack={'app_acknowledgements_hex':[]})]}, {'packets':[dict(p,ack={'app_acknowledgements_hex':['']})]}]
        for obj in variants:
            with self.subTest(obj=obj):
                with self.assertRaises(ValueError): validate(obj)
        v1 = samples()[0]
        cases = []
        for key in ('id', 'version', 'destination_client', 'payloads'):
            q = copy.deepcopy(p); del q[key]; cases.append(q)
        for key in ('timeout_height', 'source_port', 'source_channel', 'destination_port', 'destination_channel'):
            q = copy.deepcopy(v1); del q[key]; cases.append(q)
        for value in ('', 'a b', 'a:b', 'a\nb'):
            q = copy.deepcopy(p); q['id'] = value; cases.append(q)
        q = copy.deepcopy(v1); q['ack'] = {}; cases.append(q)
        q = copy.deepcopy(v1); q['timeout_height']['extra'] = 1; cases.append(q)
        q = copy.deepcopy(p); q['payloads'][0]['extra'] = 1; cases.append(q)
        q = copy.deepcopy(p); q['ack']['extra'] = 1; cases.append(q)
        for event in ({'type':'recv','stated':'accepted','block_time_s':0,'extra':1},
                      {'type':'recv','stated':'accepted'},
                      {'type':'bad','stated':'accepted','block_time_s':0},
                      {'type':'recv','stated':'bad','block_time_s':0},
                      {'type':'recv','stated':'accepted','block_time_ns':0}):
            q = copy.deepcopy(p); q['events'] = [event]; cases.append(q)
        for q in cases:
            with self.subTest(packet=q):
                with self.assertRaises(ValueError): validate({'packets':[q]})
        for value in ['0', '0x00', '00 00', 'gg', '00\n']:
            q = copy.deepcopy(p); q['payloads'][0]['value_hex'] = value
            with self.assertRaises(ValueError): validate({'packets':[q]})

    def test_samples_valid_and_bad_cli_and_json(self):
        code,out,_ = run('samples/valid.json'); self.assertEqual((code,out),(0,''))
        code,out,_ = run('--json','samples/valid.json'); self.assertEqual(code,0); self.assertEqual(json.loads(out)['summary']['packets'],3); self.assertEqual(json.loads(out)['summary']['errors'],0)
        code,out,_ = run('--json','samples/bad.json'); self.assertEqual(code,1); self.assertEqual(json.loads(out)['summary']['errors'],5)
        code, out, _ = run('samples/bad.json')
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines(), [
            'samples/bad.json:v2-wrong-commit commitment error: commitment mismatch (expected a096722aa6534040a0efbdae05765132a7b223ad306d6512f3734821bd046505, stated 0000000000000000000000000000000000000000000000000000000000000000)',
            'samples/bad.json:v2-payload-order commitment error: commitment mismatch (expected 4f756be1d203c7d8ff1f97cbd31ddb69e926553c9a8809c9a13233d593742e72, stated 80e3c502e33e2eba53904937a4bf571507ddb10eccc2a364912f3ef61c34acab); hint=payload-order',
            'samples/bad.json:v1-data-raw commitment error: commitment mismatch (expected 3ea57b8099a2a7d1680effc34f3caf26b424f5803e07919134bd00440c05c5fa, stated c14920f16dbc493f83524898d35b3e1601b647649dc21d1969b5b704d9fa3400); hint=data-not-prehashed',
            'samples/bad.json:v2-send-at-block-time timeouts error: v2 send event[0] verdict mismatch (expected rejected, stated accepted; rule: timeout_s <= block_time_s)',
            'samples/bad.json:v2-recv-at-timeout timeouts error: v2 recv event[0] verdict mismatch (expected rejected, stated accepted; rule: block_time_s >= timeout_s)',
        ])
