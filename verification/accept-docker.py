"""Run on an authorized Linux Docker worker. Creates only disposable own checkouts,
images, caches, containers and synthetic data; never pushes or publishes anything.
"""
import argparse, hashlib, json, os, pathlib, shutil, subprocess, sys, time
BASE='487e52ab777ee0bc603e18bc895159638564b473'
CANDIDATE='126820639e72bec71b3b9238a86b1802e2f855c3'
HERE=pathlib.Path(__file__).resolve().parent
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',required=True,help='New absolute directory for all lab files')
    p.add_argument('--repository',help='Optional existing public upstream checkout')
    args=p.parse_args()
    if sys.platform!='linux':p.error('Use a Linux Docker worker')
    root=pathlib.Path(args.output).resolve();root.mkdir(parents=True,exist_ok=False)
    summary={'source_commit':BASE,'ci_commit':os.getenv('GITHUB_SHA'),'run_id':os.getenv('GITHUB_RUN_ID'),'attempt':os.getenv('GITHUB_RUN_ATTEMPT'),'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'checks':[],'images':{},'status':'RUNNING'}
    def save(): (root/'summary.json').write_text(json.dumps(summary,indent=2))
    def run(name,cmd,cwd=None,expected=0):
        path=root/(name+'.log')
        with path.open('w') as f:
            f.write(json.dumps({'command':cmd,'cwd':str(cwd)})+'\n');f.flush()
            code=subprocess.run(cmd,cwd=cwd,stdout=f,stderr=subprocess.STDOUT).returncode
            f.write('\nExitCode: '+str(code)+'\n')
        summary['checks'].append({'name':name,'exit_code':code,'expected':expected,'ok':code==expected});save()
        if code!=expected: raise RuntimeError(name+' failed; see '+path.name)
    try:
        run('docker-version',['docker','version'])
        repo=pathlib.Path(args.repository).resolve() if args.repository else root/'upstream'
        if not args.repository:run('clone',['git','clone','https://github.com/gtsteffaniak/filebrowser.git',str(repo)])
        for variant in ['original','patched']:
            checkout=root/variant
            run('checkout-'+variant,['git','worktree','add','--detach',str(checkout),BASE],repo)
            assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=checkout,text=True).strip()==BASE
        patched=root/'patched'
        run('fetch-candidate',['git','fetch','https://github.com/Leon-Digital/filebrowser.git','refs/heads/candidate/stable-2.1.0-quota'],repo)
        run('candidate-checkout',['git','checkout','--detach',CANDIDATE],patched)
        if subprocess.check_output(['git','rev-parse','HEAD^'],cwd=patched,text=True).strip()!=BASE:
            raise ValueError('Unexpected candidate parent')
        run('candidate-diff-check',['git','diff','--check',BASE,CANDIDATE],patched)
        changed=subprocess.check_output(['git','diff','--name-only',BASE,CANDIDATE],cwd=patched,text=True).splitlines()
        test='backend/pkg/settings/settings_scopes_quota_test.go'
        if set(changed)!={'backend/pkg/settings/settings.go',test}: raise ValueError('Unexpected changed files')
        patch_commit=CANDIDATE
        summary['patch_commit']=CANDIDATE
        save()
        shutil.copy2(root/'patched'/test,root/'original'/test)
        run('diff-check',['git','diff','--check'],root/'patched')
        cache=root/'go-cache';cache.mkdir()
        def go(name,variant,commands,expected=0):
            # Only disposable source/cache mounts. Uses the Go module's original versions.
            cmd=['docker','run','--rm','--user',f'{os.getuid()}:{os.getgid()}',
                '--cpus','2','--memory','3g','--pids-limit','256',
                '--mount',f'type=bind,src={root/variant},dst=/src',
                '--mount',f'type=bind,src={cache},dst=/cache',
                '--env','GOCACHE=/cache/build','--env','GOMODCACHE=/cache/mod','--env','GOPATH=/cache/go','--env','GOMAXPROCS=2',
                '--workdir','/src/backend','golang:1.27.4','sh','-ec',commands]
            run(name,cmd,expected=expected)
        go('regression-before','original',"go test ./pkg/settings -run '^TestMergeDefaultEnabledBackendScopes_PreservesPersistedScope$' -count=1 -json",1)
        events=[]
        for line in (root/'regression-before.log').read_text().splitlines():
            try:events.append(json.loads(line))
            except ValueError:pass
        failures=[e for e in events if e.get('Action')=='fail' and '/enabled=' in e.get('Test','')]
        if len(failures)!=8:raise RuntimeError('Control must execute and fail all eight regression variants')
        go('regression-after','patched',"go test ./pkg/settings -run '^TestMergeDefaultEnabledBackendScopes' -count=1 -json")
        passed=set()
        for line in (root/'regression-after.log').read_text().splitlines():
            try: event=json.loads(line)
            except ValueError: continue
            if event.get('Action')=='pass': passed.add(event.get('Test'))
        failed_names={e['Test'] for e in failures}
        quota_failures={e.get('Test') for e in events if 'persisted quota changed:' in e.get('Output','')}
        if len(failed_names)!=8 or not failed_names <= (passed & quota_failures):
            raise RuntimeError('Expected the same eight quota-specific failures and passes')
        (root/'original'/test).unlink()
        go('package-tests','patched','go test -race -count=1 -timeout=120s ./pkg/settings ./internal/database/users ./internal/database/sqldb ./cmd')
        go('go-vet','patched','go vet ./pkg/settings ./internal/database/users ./internal/database/sqldb ./cmd')
        go('gofmt','patched','test -z "$(gofmt -l pkg/settings/settings.go pkg/settings/settings_scopes_quota_test.go)"')
        for variant in ['original','patched']:
            tag='filebrowser-issue3293:'+variant+'-'+hashlib.sha256(str(root).encode()).hexdigest()[:12]
            revision = BASE if variant=='original' else patch_commit
            run('docker-build-'+variant,['docker','build','--build-arg=VERSION=issue3293-test','--build-arg=REVISION='+revision,'-t',tag,'-f','_docker/Dockerfile','.'],root/variant)
            image_id=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',tag],text=True).strip()
            summary['images'][variant]={'tag':tag,'id':image_id,'revision':revision};save()
            command=[sys.executable,str(HERE/'scope_lab.py'),'--docker-image',tag,'--root',str(root/('lab-'+variant)),'--report',str(root/('docker-'+variant+'.json'))]
            if variant=='original':command+=['--expect-loss']
            run('api-sqlite-'+variant,command)
        run('export-original-image',['docker','save','-o',str(root/'stable-v2.1.0-original-rollback-image.tar'),summary['images']['original']['tag']])
        run('export-tested-image',['docker','save','-o',str(root/'stable-quota-image.tar'),summary['images']['patched']['tag']])
        summary['status']='PASS'
    except Exception as e:
        summary['status']='FAIL_OR_BLOCKED';summary['error']=str(e)
    finally:
        summary['finished_utc']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime());save()
    print(json.dumps(summary,indent=2))
    return 0 if summary['status']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())
