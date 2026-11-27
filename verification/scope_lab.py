"""Issue #3293 API/SQLite restart acceptance, stdlib only, disposable loopback lab.

Runs on Windows or Linux. It never opens an existing database or external service.
Use --expect-loss with the original binary as a sensitivity control.
"""
import argparse
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

class ScopeLab:
    def __init__(self, binary, root, docker_image=None):
        self.binary = str(Path(binary).resolve()) if binary else None
        self.docker_image = docker_image
        self.container = None
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=False)
        self.db = self.root/'database.sqlite'
        self.sources = {'Enabled':self.root/'enabled', 'Explicit':self.root/'explicit'}
        self.markers = {}
        for name, path in self.sources.items():
            path.mkdir()
            marker = ('synthetic-'+name+'-'+secrets.token_hex(16)).encode()
            (path/'marker.txt').write_bytes(marker)
            self.markers[name] = marker
        with socket.socket() as s:
            s.bind(('127.0.0.1',0))
            self.port = s.getsockname()[1]
        self.url = f'http://127.0.0.1:{self.port}'
        self.password = secrets.token_urlsafe(24)
        # JSON is accepted by the YAML parser and avoids platform path escaping.
        config = {
            'http':{'listen':'0.0.0.0' if docker_image else '127.0.0.1','port':self.port,'disableWebDAV':True},
            'server':{'disableUpdateCheck':True,'disablePreviews':True,'cacheDir':str(self.root/'cache'),
                'database':{'path':str(self.db)},
                'sources':[{'name':name,'path':str(path),'config':{'defaultEnabled':name=='Enabled'}} for name,path in self.sources.items()]},
            'auth':{'methods':{'password':{'enabled':True,'signup':False,'adminPassword':self.password}}}
        }
        self.config = self.root/'config.yaml'
        # Emit block YAML; the application's configuration reader expects YAML.
        def yaml_lines(value, indent=0):
            lines = []
            pad = ' '*indent
            if isinstance(value,dict):
                for key,item in value.items():
                    if isinstance(item,(dict,list)):
                        lines.append(pad+key+':')
                        lines.extend(yaml_lines(item,indent+2))
                    else: lines.append(pad+key+': '+json.dumps(item))
            elif isinstance(value,list):
                for item in value:
                    nested = yaml_lines(item,indent+2)
                    lines.append(pad+'- '+nested[0].lstrip())
                    lines.extend(nested[1:])
            return lines
        self.config.write_text('\n'.join(yaml_lines(config))+'\n',encoding='utf-8')
        self.process = None
        self.checks = []
        self.snapshots = []
    def check(self, name, ok, **details):
        self.checks.append(dict(test=name,ok=bool(ok),**details))
    def request(self,path,method='GET',data=None,client=None,headers=None):
        headers = dict(headers or {})
        if data is not None:
            data = json.dumps(data).encode()
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(self.url+path,data=data,method=method,headers=headers)
        client = client or urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with client.open(req,timeout=15) as r:
                return r.status,r.read()
        except urllib.error.HTTPError as r:
            return r.code,r.read()
    def login(self, username, password):
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        status,_ = self.request('/api/auth/login?'+urllib.parse.urlencode({'username':username}),'POST',client=client,headers={'X-Password':urllib.parse.quote(password,safe='')})
        if status!=200: raise RuntimeError(f'Login failed: HTTP {status}')
        return client
    def start(self):
        env = {k:v for k,v in os.environ.items() if not k.startswith('FILEBROWSER_')}
        env['TMPDIR'] = env['TEMP'] = env['TMP'] = str(self.root)
        self.log = (self.root/'server.log').open('ab')
        if self.docker_image:
            if os.name!='posix': raise RuntimeError('Run Docker acceptance on Linux')
            if not self.container:
                command = ['docker','create','--name','issue3293-'+secrets.token_hex(8),
                    '--user',f'{os.getuid()}:{os.getgid()}',
                    '--cpus','1','--memory','1g','--pids-limit','128',
                    '--publish',f'127.0.0.1:{self.port}:{self.port}',
                    '--mount',f'type=bind,src={self.root},dst={self.root}',
                    '--env','FILEBROWSER_DATABASE_PATH='+str(self.db),
                    '--env','FILEBROWSER_CONFIG='+str(self.config),
                    self.docker_image,'-c',str(self.config),'--no-input']
                self.container = subprocess.check_output(command,text=True).strip()
            command = ['docker','start','--attach',self.container]
        else:
            command = [self.binary,'-c',str(self.config),'--no-input']
        self.process = subprocess.Popen(command,cwd=self.root,env=env,stdout=self.log,stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
        deadline = time.monotonic()+45
        while time.monotonic()<deadline:
            if self.process.poll() is not None: raise RuntimeError('Test server exited during startup')
            try:
                if self.request('/health')[0]==200: return
            except OSError: pass
            time.sleep(.1)
        raise TimeoutError('Test server health deadline')
    def stop(self):
        if self.container:
            subprocess.run(['docker','stop','--time','15',self.container],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,check=False)
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try: self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill(); self.process.wait(timeout=5)
        if getattr(self,'log',None): self.log.close()
    def snapshot(self,phase,admin):
        status,body = self.request('/api/users?username=scopeuser',client=admin)
        if status!=200: raise RuntimeError(f'User read: HTTP {status}')
        api = json.loads(body)
        with sqlite3.connect(self.db.as_uri()+'?mode=ro',uri=True) as con:
            row = con.execute('SELECT user_id,user_data FROM users WHERE username=?',('scopeuser',)).fetchone()
            data = json.loads(row[1])
        # Save complete scopes, never passwords, session material, or private paths.
        scopes = data['backendScopes']
        names = {str(path):name for name,path in self.sources.items()}
        normalized = [dict(s,path=names.get(s['path'],'UNKNOWN')) for s in scopes]
        stat = self.db.stat()
        snap = {'phase':phase,'api_scopes':api['scopes'],'db_scopes':normalized,'user_id':row[0],
            'db_identity':{'device':stat.st_dev,'inode':stat.st_ino},'container_id':self.container}
        self.snapshots.append(snap)
        api_map = {s['name']:s for s in api['scopes']}
        db_map = {s['path']:s for s in normalized}
        self.check(phase+'-both-sources',set(api_map)==set(self.sources) and set(db_map)==set(self.sources))
        for name in self.sources:
            a,d = api_map[name],db_map[name]
            self.check(phase+'-api-db-'+name,all(a.get(k)==d.get(k) for k in ['scope','quota','permissions']))
        return snap
    def controls(self,phase):
        client = self.login('scopeuser',self.user_password)
        self.check(phase+'-test-user-login',True)
        for name,marker in self.markers.items():
            query = urllib.parse.urlencode({'source':name,'file':'/marker.txt'})
            status,body = self.request('/api/resources/download?'+query,client=client)
            self.check(phase+'-download-'+name,status==200 and body==marker,http=status,sha256=hashlib.sha256(body).hexdigest())
            self.check(phase+'-file-unchanged-'+name,(self.sources[name]/'marker.txt').read_bytes()==marker)
    def run(self,expect_loss):
        self.start()
        admin = self.login('admin',self.password)
        self.user_password = secrets.token_urlsafe(24)
        perms = {
            'Enabled':{'view':True,'download':True,'create':True,'modify':False,'delete':False},
            'Explicit':{'view':True,'download':True,'create':False,'modify':True,'delete':False}}
        scopes = [dict(name=n,scope='/',permissions=p) for n,p in perms.items()]
        payload = {'username':'scopeuser','password':self.user_password,'loginMethod':'password',
            'permissions':{'admin':False,'api':True,'share':False,'realtime':False},'scopes':scopes}
        status,_ = self.request('/api/users','POST',{'data':payload},admin,{'X-Password':self.password})
        if status not in [200,201]: raise RuntimeError(f'Create user: HTTP {status}')
        for i,s in enumerate(scopes):
            s['quota']={'limitBytes':(30+20*i)*1024*1024,'meter':['index_scope','accounted'][i]}
        status,_ = self.request('/api/users?username=scopeuser','PATCH',{'which':['scopes'],'data':{'scopes':scopes}},admin,{'X-Password':self.password})
        if status!=204: raise RuntimeError(f'Update quotas: HTTP {status}')
        before = self.snapshot('before',admin)
        self.check('distinct-nonempty-quota-ids',len({s.get('quota',{}).get('id') for s in before['api_scopes']})==2 and all(s.get('quota',{}).get('id') for s in before['api_scopes']))
        for i,name in enumerate(self.sources):
            configured = next(s for s in before['api_scopes'] if s['name']==name)
            q = configured['quota']
            self.check('quota-configured-'+name,q['limitBytes']==(30+20*i)*1024*1024 and q['meter']==['index_scope','accounted'][i])
            self.check('permissions-configured-'+name,all(configured['permissions'].get(k)==v for k,v in perms[name].items()))
        self.controls('before')
        for number in [1,2]:
            self.stop(); self.start()
            admin = self.login('admin',self.password)
            after = self.snapshot('restart-'+str(number),admin)
            self.check(f'restart-{number}-same-database',after['db_identity']==before['db_identity'] and after['user_id']==before['user_id'])
            if self.docker_image:
                self.check(f'restart-{number}-same-container',after['container_id']==before['container_id'])
            same = after['api_scopes']==before['api_scopes'] and after['db_scopes']==before['db_scopes']
            if expect_loss:
                self.check(f'restart-{number}-control-detects-quota-loss',not same and all(not s.get('quota') for s in after['api_scopes']) and all(not s.get('quota') for s in after['db_scopes']))
                for kind in ['api_scopes','db_scopes']:
                    strip = lambda rows:[{k:v for k,v in s.items() if k!='quota'} for s in rows]
                    self.check(f'restart-{number}-control-retains-other-fields-'+kind,strip(after[kind])==strip(before[kind]))
            else:
                self.check(f'restart-{number}-complete-scopes-preserved',same)
            self.controls('restart-'+str(number))

def main():
    p = argparse.ArgumentParser()
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument('--binary')
    target.add_argument('--docker-image')
    p.add_argument('--root',required=True)
    p.add_argument('--report',required=True)
    p.add_argument('--expect-loss',action='store_true')
    args = p.parse_args()
    lab = ScopeLab(args.binary,args.root,args.docker_image)
    result = {'platform':os.name,'binary_sha256':sha(args.binary) if args.binary else None,'docker_image':args.docker_image,'expect_loss':args.expect_loss,'checks':lab.checks,'snapshots':lab.snapshots}
    try:
        lab.run(args.expect_loss)
    except Exception as e:
        result['error'] = type(e).__name__+': '+str(e)
    finally:
        lab.stop()
        if lab.container:
            result['container_id'] = lab.container
            result['docker_image_id'] = subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',args.docker_image],text=True).strip()
            subprocess.run(['docker','rm',lab.container],stdout=subprocess.DEVNULL,check=False)
        result['status']='PASS' if 'error' not in result and lab.checks and all(c['ok'] for c in lab.checks) else 'FAIL'
        Path(args.report).write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps({'status':result['status'],'checks':len(lab.checks),'failed':[c['test'] for c in lab.checks if not c['ok']],'error':result.get('error')}))
    return 0 if result['status']=='PASS' else 1

if __name__=='__main__': raise SystemExit(main())
