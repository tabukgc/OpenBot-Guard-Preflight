import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import guard

ROOT = Path(__file__).resolve().parents[1]
GOOD = json.loads((ROOT/'examples/hardened.synthetic.json').read_text())
BAD = json.loads((ROOT/'examples/unsafe.synthetic.json').read_text())

def statuses(doc):
    return {r['id']:r['status'] for r in guard.validate(doc)}

def mutation(key, value, target='HostConfig'):
    d=copy.deepcopy(GOOD)
    d[0][target][key]=value
    return d

class GuardTests(unittest.TestCase):
    def test_good(self):
        self.assertEqual(set(statuses(GOOD).values()),{'PASS'})
        self.assertEqual(len(statuses(GOOD)),15)
    def test_bad(self):
        self.assertEqual(set(statuses(BAD).values()),{'FAIL'})
    def test_no_mutation(self):
        d=copy.deepcopy(GOOD); guard.validate(d); self.assertEqual(d,GOOD)
    def test_strict_json(self):
        for raw in (b'{"a":1,"a":2}', b'NaN', b'Infinity', b'-Infinity'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                guard.strict_json(raw)
    def test_wrong_shape(self):
        for d in ({}, [], [None], [GOOD[0],GOOD[0]], [{'HostConfig':{},'Config':None}]):
            with self.subTest(doc=type(d)),self.assertRaises(ValueError):
                guard.validate(d)
    def test_empty_config_fails(self):
        self.assertEqual(set(statuses([{'HostConfig':{},'Config':{}}]).values()),{'FAIL'})
    def test_missing_required_fields(self):
        # Docker omitempty fields are exempt: absence is canonical empty
        # (see test_omitempty_absence_equals_empty).
        omitempty={'KernelMemory','KernelMemoryTCP','Sysctls','Annotations',
                   'Mounts','Tmpfs','StorageOpt','InitPath'}
        for key in GOOD[0]['HostConfig']:
            if key in omitempty: continue
            d=copy.deepcopy(GOOD); del d[0]['HostConfig'][key]
            with self.subTest(key=key):
                self.assertIn('FAIL',statuses(d).values())
    def test_missing_mounts(self):
        d=copy.deepcopy(GOOD);del d[0]['Mounts']
        self.assertEqual(statuses(d)['mounts'],'FAIL')
    def test_wrong_numeric_types(self):
        for key,rule in [('Memory','memory'),('MemorySwap','swap'),('PidsLimit','pids'),('NanoCpus','cpu')]:
            for v in [True,False,0,-1,0.5,'64',None,[],{}]:
                with self.subTest(key=key,value=v):
                    self.assertEqual(statuses(mutation(key,v))[rule],'FAIL')
    def test_limits(self):
        for key,rule,n in [('Memory','memory',guard.MAX_MEMORY),('NanoCpus','cpu',guard.MAX_NANO_CPUS),('PidsLimit','pids',guard.MAX_PIDS)]:
            self.assertEqual(statuses(mutation(key,n))[rule],'PASS')
            self.assertEqual(statuses(mutation(key,n+1))[rule],'FAIL')
    def test_cli_good(self):
        p=subprocess.run([sys.executable,str(ROOT/'guard.py'),str(ROOT/'examples/hardened.synthetic.json'),'--synthetic'],capture_output=True,timeout=5)
        self.assertEqual(p.returncode,0)
        d=json.loads(p.stdout)
        self.assertEqual(d['scope'],'SYNTHETIC_FIXTURE')
        self.assertFalse(d['runtime_attestation'])
        self.assertEqual(d['status'],'PASS')
    def test_cli_bad(self):
        p=subprocess.run([sys.executable,str(ROOT/'guard.py'),str(ROOT/'examples/unsafe.synthetic.json'),'--synthetic'],capture_output=True,timeout=5)
        self.assertEqual(p.returncode,2)
        self.assertEqual(json.loads(p.stdout)['status'],'FAIL')
    def test_cli_invalid_and_no_echo(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'secret-name.json';path.write_text('PRIVATE_SENTINEL invalid json')
            p=subprocess.run([sys.executable,str(ROOT/'guard.py'),str(path)],capture_output=True,timeout=5)
            self.assertEqual(p.returncode,3)
            self.assertNotIn(b'PRIVATE_SENTINEL',p.stdout+p.stderr)
            self.assertNotIn(b'secret-name',p.stdout+p.stderr)
            self.assertEqual(json.loads(p.stdout)['status'],'INVALID_INPUT')
    def test_no_env_echo(self):
        d=copy.deepcopy(GOOD);d[0]['Config']['Env']=['TOKEN=PRIVATE_SENTINEL']
        self.assertNotIn('PRIVATE_SENTINEL',json.dumps(guard.validate(d)))
    def test_file_guards(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'big';p.write_bytes(b'x'*(guard.MAX_BYTES+1))
            with self.assertRaises(ValueError): guard.read_snapshot(p)
            with self.assertRaises(ValueError): guard.read_snapshot(t)
            if hasattr(os,'O_NOFOLLOW'):
                s=Path(t)/'link';s.symlink_to(p)
                with self.assertRaises(OSError): guard.read_snapshot(s)
            if hasattr(os,'mkfifo'):
                f=Path(t)/'fifo';os.mkfifo(f)
                with self.assertRaises(ValueError):guard.read_snapshot(f)

    def test_config_volumes_rejected(self):
        self.assertEqual(statuses(mutation('Volumes',{'/data':{}},'Config'))['mounts'],'FAIL')
    def test_exposed_ports_rejected(self):
        self.assertEqual(statuses(mutation('ExposedPorts',{'80/tcp':{}},'Config'))['ports'],'FAIL')
    def test_network_settings_inconsistent_rejected(self):
        d=copy.deepcopy(GOOD)
        d[0]['NetworkSettings']={'Networks':{'bridge':{'IPAddress':'172.17.0.2'}},'Ports':{}}
        self.assertEqual(statuses(d)['network'],'FAIL')
        d=copy.deepcopy(GOOD)
        d[0]['NetworkSettings']={'Networks':{'none':{'IPAddress':'10.0.0.2'}},'Ports':{}}
        self.assertEqual(statuses(d)['network'],'FAIL')
        d=copy.deepcopy(GOOD)
        d[0]['NetworkSettings']={'Networks':{'none':{'IPAddress':''}},
                                 'Ports':{'80/tcp':[{'HostPort':'8080'}]}}
        self.assertEqual(statuses(d)['network'],'FAIL')
    def test_apparmor_unconfined_rejected(self):
        d=copy.deepcopy(GOOD); d[0]['AppArmorProfile']='unconfined'
        self.assertEqual(statuses(d)['security_opt'],'FAIL')
    def test_missing_hardening_fields_fail_closed(self):
        for key,rule in [('GroupAdd','user'),('UsernsMode','user'),
                         ('MaskedPaths','readonly'),('ReadonlyPaths','readonly'),
                         ('LogConfig','network'),('ShmSize','mounts')]:
            d=copy.deepcopy(GOOD); del d[0]['HostConfig'][key]
            with self.subTest(key=key):
                self.assertEqual(statuses(d)[rule],'FAIL')
    def test_cli_reproducible(self):
        outs=[]
        for _ in range(2):
            p=subprocess.run([sys.executable,str(ROOT/'guard.py'),
                              str(ROOT/'examples/hardened.synthetic.json'),'--synthetic'],
                             capture_output=True,timeout=5)
            self.assertEqual(p.returncode,0); outs.append(p.stdout)
        self.assertEqual(outs[0],outs[1])
    def test_cli_deep_nesting_invalid_not_crash(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'deep.json'; path.write_bytes(b'['*200000+b']'*200000)
            p=subprocess.run([sys.executable,str(ROOT/'guard.py'),str(path)],
                             capture_output=True,timeout=10)
            self.assertEqual(p.returncode,3)
            self.assertEqual(json.loads(p.stdout)['status'],'INVALID_INPUT')
            self.assertNotIn(b'Traceback',p.stderr)

    def test_missing_snapshot_sections_fail_closed(self):
        # Sanad rc.2 findings 1-4: deleting a section must not pass.
        for mutate,rule in [
            (lambda d: d[0].pop('NetworkSettings'),'network'),
            (lambda d: d[0].pop('AppArmorProfile'),'security_opt'),
            (lambda d: d[0]['Config'].pop('Volumes'),'mounts'),
            (lambda d: d[0]['NetworkSettings'].pop('Networks'),'network'),
            (lambda d: d[0]['NetworkSettings'].pop('Ports'),'network'),
        ]:
            d=copy.deepcopy(GOOD); mutate(d)
            with self.subTest(rule=rule):
                self.assertEqual(statuses(d)[rule],'FAIL')
    def test_log_rotation_must_be_bounded(self):
        # Sanad finding 5: json-file defaults to unlimited size.
        for cfg in [{},{'max-file':'3'},{'max-size':'100g'},
                    {'max-size':'10m','max-file':'1000'},
                    {'max-size':'-1'},{'max-size':'0'},{'max-size':'10x'},
                    {'max-size':'10m','unknown-opt':'x'}]:
            d=mutation('LogConfig',{'Type':'json-file','Config':cfg})
            with self.subTest(cfg=cfg):
                self.assertEqual(statuses(d)['network'],'FAIL')
        d=mutation('LogConfig',{'Type':'local','Config':{'max-size':'100g'}})
        self.assertEqual(statuses(d)['network'],'FAIL')
    def test_json_file_requires_explicit_max_file(self):
        # Release-gate contradiction: docs required explicit max-file for
        # json-file while the code accepted its absence.
        for cfg in [{'max-size':'10m'},{'max-file':'3'}]:
            d=mutation('LogConfig',{'Type':'json-file','Config':cfg})
            with self.subTest(cfg=cfg):
                self.assertEqual(statuses(d)['network'],'FAIL')
    def test_log_bounded_variants_pass(self):
        # Correct configurations must not be rejected: explicit bounded
        # json-file, local driver relying on its documented bounded
        # default rotation, and logging disabled.
        for lc in [{'Type':'json-file','Config':{'max-size':'20m','max-file':'5'}},
                   {'Type':'json-file','Config':{'max-size':'1048576','max-file':'1'}},
                   {'Type':'local','Config':{}},
                   {'Type':'local','Config':{'max-size':'10m','max-file':'3','compress':'true'}},
                   {'Type':'none','Config':{}}]:
            d=mutation('LogConfig',lc)
            with self.subTest(lc=lc):
                self.assertEqual(statuses(d)['network'],'PASS')
    def test_gateway_contradiction_rejected(self):
        # Sanad finding 6: gateways/MAC/prefixes contradict network=none.
        for mutate in [
            lambda d: d[0]['NetworkSettings'].update(Gateway='172.17.0.1'),
            lambda d: d[0]['NetworkSettings'].update(IPv6Gateway='fd00::1'),
            lambda d: d[0]['NetworkSettings']['Networks']['none'].update(Gateway='172.17.0.1'),
            lambda d: d[0]['NetworkSettings']['Networks']['none'].update(IPv6Gateway='fd00::1'),
            lambda d: d[0]['NetworkSettings']['Networks']['none'].update(MacAddress='02:42:ac:11:00:02'),
            lambda d: d[0]['NetworkSettings']['Networks']['none'].update(IPPrefixLen=16),
            lambda d: d[0]['NetworkSettings']['Networks']['none'].update(Aliases=['other']),
        ]:
            d=copy.deepcopy(GOOD); mutate(d)
            self.assertEqual(statuses(d)['network'],'FAIL')
    def test_restart_policy_must_be_no(self):
        # Finding 7 decision: one-shot profile; daemon resurrection and
        # crash-loop retries are out of profile.
        for rp in [{'Name':'always','MaximumRetryCount':0},
                   {'Name':'unless-stopped','MaximumRetryCount':0},
                   {'Name':'on-failure','MaximumRetryCount':0},
                   {'Name':'on-failure','MaximumRetryCount':3},
                   {'Name':'no','MaximumRetryCount':3},None,{}]:
            d=mutation('RestartPolicy',rp)
            with self.subTest(rp=rp):
                self.assertEqual(statuses(d)['runtime'],'FAIL')
        d=copy.deepcopy(GOOD); del d[0]['HostConfig']['RestartPolicy']
        self.assertEqual(statuses(d)['runtime'],'FAIL')
        for rp in [{'Name':'no','MaximumRetryCount':0},
                   {'Name':'','MaximumRetryCount':0}]:
            self.assertEqual(statuses(mutation('RestartPolicy',rp))['runtime'],'PASS')
    def test_live_docker_28_snapshots(self):
        # Real Docker 28.0.4 allowlist snapshots from the live gate
        # (Sanad evidence, 2026-12-14). Safe must pass 15/15; negative
        # must fail on its real violations only.
        safe=json.loads((ROOT/'examples/live-docker-28.0.4-safe.json').read_text(encoding='utf-8'))
        self.assertTrue(all(v=='PASS' for v in statuses(safe).values()))
        neg=json.loads((ROOT/'examples/live-docker-28.0.4-negative.json').read_text(encoding='utf-8'))
        failed={k for k,v in statuses(neg).items() if v=='FAIL'}
        self.assertEqual(failed,{'readonly','capabilities','security_opt','user'})
    def test_omitempty_absence_equals_empty(self):
        # Docker/Moby omitempty fields: absence is canonical empty.
        for key in ['KernelMemory','KernelMemoryTCP','Sysctls','Annotations',
                    'Mounts','Tmpfs','StorageOpt','InitPath']:
            d=copy.deepcopy(GOOD); d[0]['HostConfig'].pop(key,None)
            with self.subTest(key=key):
                self.assertTrue(all(v=='PASS' for v in statuses(d).values()))
        d=copy.deepcopy(GOOD); d[0]['Config'].pop('ExposedPorts',None)
        self.assertTrue(all(v=='PASS' for v in statuses(d).values()))
    def test_omitempty_tampering_still_fails(self):
        # Present non-empty/wrong-typed values fail closed.
        cases=[('KernelMemory',134217728,'memory'),('KernelMemoryTCP',1,'memory'),
               ('KernelMemory','0','memory'),
               ('Sysctls',{'net.ipv4.ip_forward':'1'},'security_opt'),
               ('Annotations',{'run.oci.keep_original_groups':'1'},'security_opt'),
               ('Mounts',[{'Type':'bind','Source':'/','Target':'/host'}],'mounts'),
               ('Tmpfs',{'/run':'rw'},'mounts'),
               ('StorageOpt',{'size':'10G'},'mounts'),
               ('InitPath','/tmp/init','runtime'),
               ('Sysctls','net.ipv4.ip_forward=1','security_opt')]
        for key,val,rule in cases:
            d=mutation(key,val)
            with self.subTest(key=key):
                self.assertEqual(statuses(d)[rule],'FAIL')
        d=copy.deepcopy(GOOD); d[0]['Config']['ExposedPorts']={'80/tcp':{}}
        self.assertEqual(statuses(d)['ports'],'FAIL')
    def test_omitempty_exact_empty_types(self):
        for key, invalid, rule in [
            ('Sysctls', [], 'security_opt'), ('Annotations', [], 'security_opt'),
            ('Tmpfs', [], 'mounts'), ('StorageOpt', [], 'mounts'),
            ('Mounts', {}, 'mounts'), ('Capabilities', {}, 'capabilities'),
        ]:
            with self.subTest(key=key):
                self.assertEqual(statuses(mutation(key, invalid))[rule], 'FAIL')
        for key, valid, rule in [
            ('Sysctls', {}, 'security_opt'), ('Annotations', {}, 'security_opt'),
            ('Tmpfs', {}, 'mounts'), ('StorageOpt', {}, 'mounts'),
            ('Mounts', [], 'mounts'), ('Capabilities', [], 'capabilities'),
        ]:
            with self.subTest(key=key):
                self.assertEqual(statuses(mutation(key, valid))[rule], 'PASS')
    def test_unverified_label(self):
        p=subprocess.run([sys.executable,str(ROOT/'guard.py'),str(ROOT/'examples/hardened.synthetic.json')],capture_output=True,timeout=5)
        self.assertEqual(json.loads(p.stdout)['scope'],'UNVERIFIED_INSPECT_SNAPSHOT')
        self.assertFalse(json.loads(p.stdout)['runtime_attestation'])

ATTACKS=[
 ('host_network','NetworkMode','host','network'),
 ('shared_network','NetworkMode','container:other','network'),
 ('unlimited_swap','MemorySwap',-1,'swap'),
 ('privileged','Privileged',True,'privileged'),
 ('readonly_false','ReadonlyRootfs',False,'readonly'),
 ('cap_add','CapAdd',['SYS_ADMIN'],'capabilities'),
 ('cap_drop_missing','CapDrop',[],'capabilities'),
 ('seccomp_off','SecurityOpt',['no-new-privileges','seccomp=unconfined'],'security_opt'),
 ('no_nnp','SecurityOpt',None,'security_opt'),
 ('host_pid','PidMode','host','namespaces'),
 ('host_ipc','IpcMode','host','namespaces'),
 ('host_uts','UTSMode','host','namespaces'),
 ('host_cgroup','CgroupnsMode','host','namespaces'),
 ('socket_bind','Binds',['/var/run/docker.sock:/var/run/docker.sock'],'mounts'),
 ('volume_from','VolumesFrom',['other'],'mounts'),
 ('tmpfs','Tmpfs',{'/tmp':'rw'},'mounts'),
 ('device','Devices',[{}],'devices'),
 ('device_request','DeviceRequests',[{}],'devices'),
 ('device_rule','DeviceCgroupRules',['a *:* rwm'],'devices'),
 ('custom_runtime','Runtime','custom','runtime'),
 ('publish_all','PublishAllPorts',True,'ports'),
 ('port_bind','PortBindings',{'80/tcp':[{}]},'ports'),
 ('group_add_root','GroupAdd',['0'],'user'),
 ('userns_host','UsernsMode','host','user'),
 ('masked_paths_emptied','MaskedPaths',[],'readonly'),
 ('readonly_paths_emptied','ReadonlyPaths',[],'readonly'),
 ('masked_path_removed','MaskedPaths',['/proc/kcore'],'readonly'),
 ('log_driver_network','LogConfig',{'Type':'fluentd','Config':{'fluentd-address':'203.0.113.1:24224'}},'network'),
 ('log_driver_syslog','LogConfig',{'Type':'syslog','Config':{}},'network'),
 ('shm_huge','ShmSize',8*1024**3,'mounts'),
 ('shm_zero','ShmSize',0,'mounts'),
 ('sysctls','Sysctls',{'net.ipv4.ip_forward':'1'},'security_opt'),
 ('annotations','Annotations',{'example':'x'},'security_opt'),
 ('ulimits','Ulimits',[{'Name':'nofile','Soft':1048576,'Hard':1048576}],'pids'),
 ('oom_kill_disabled','OomKillDisable',True,'memory'),
 ('oom_score_shield','OomScoreAdj',-1000,'memory'),
 ('cpu_quota_alternate','CpuQuota',800000,'cpu'),
 ('cpu_realtime','CpuRealtimeRuntime',950000,'cpu'),
 ('cpu_shares_huge','CpuShares',262144,'cpu'),
 ('cgroup_parent_root','CgroupParent','/','namespaces'),
 ('links','Links',['other:other'],'network'),
 ('dns','Dns',['8.8.8.8'],'network'),
 ('extra_hosts','ExtraHosts',['x:1.2.3.4'],'network'),
 ('init_path','InitPath','/tmp/evil','runtime'),
 ('capabilities_field','Capabilities',['SYS_ADMIN'],'capabilities'),
]
def make_attack(key,value,rule):
    def test(self):
        self.assertEqual(statuses(mutation(key,value))[rule],'FAIL')
    return test
for name,key,value,rule in ATTACKS:
    setattr(GuardTests,'test_reject_'+name,make_attack(key,value,rule))
def test_root_user(self):
    self.assertEqual(statuses(mutation('User','0:0','Config'))['user'],'FAIL')
GuardTests.test_root_user=test_root_user

if __name__=='__main__':
    unittest.main()
