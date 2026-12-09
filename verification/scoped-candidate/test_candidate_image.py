import copy
import gzip
import io
import json
import tarfile
import unittest
import build_candidate_image as build

class CandidateImageTests(unittest.TestCase):
    def setUp(self):
        self.layer = b'unchanged base layer fixture'
        self.config = {'os':'linux','architecture':'amd64','config':{
            'WorkingDir':'/home/filebrowser','Entrypoint':['./filebrowser'],
            'Env':['FILEBROWSER_CONFIG=/home/filebrowser/data/config.yaml'],
            'User':'filebrowser','Healthcheck':{'Test':['CMD-SHELL','curl localhost:80/health']}
        },'rootfs':{'type':'layers','diff_ids':['sha256:'+build.sha(self.layer)]}}
        raw = build.encoded(self.config)
        self.base_id = build.sha(raw)
        self.files = {'config':raw,'layer':self.layer,'manifest.json':build.encoded([
            {'Config':'config','Layers':['layer'],'RepoTags':['base:fixture']}])}
        self.app = {'app/filebrowser':b'tested executable fixture',
                    'app/internal/web/dist/index.html':b'new html fixture',
                    'app/internal/web/dist/assets/app.js':b'new js fixture'}
        self.binary_sha = build.sha(self.app['app/filebrowser'])

    def test_exact_runtime_and_binary_frontend_overlay_reproducible(self):
        archive,evidence=build.assemble(self.files,self.app,base_id=self.base_id,binary_sha=self.binary_sha)
        repeated,_=build.assemble(self.files,self.app,base_id=self.base_id,binary_sha=self.binary_sha)
        self.assertEqual(archive,repeated)
        packed=build.compressed(archive)
        self.assertEqual(packed,build.compressed(repeated))
        self.assertEqual(gzip.decompress(packed),archive)
        files=build.archive_files(archive)
        descriptor=json.loads(files['index.json'])['manifests'][0]
        manifest_bytes=files['blobs/sha256/'+descriptor['digest'].split(':')[1]]
        self.assertEqual('sha256:'+build.sha(manifest_bytes),descriptor['digest'])
        manifest=json.loads(manifest_bytes)
        config_bytes=files['blobs/sha256/'+manifest['config']['digest'].split(':')[1]]
        self.assertEqual('sha256:'+build.sha(config_bytes),evidence['image_id'])
        cfg=json.loads(config_bytes)
        runtime=cfg['config'];runtime.pop('Labels')
        self.assertEqual(runtime,self.config['config'])
        self.assertEqual(cfg['rootfs']['diff_ids'][0],self.config['rootfs']['diff_ids'][0])
        last=files['blobs/sha256/'+manifest['layers'][-1]['digest'].split(':')[1]]
        self.assertEqual('sha256:'+build.sha(last),cfg['rootfs']['diff_ids'][-1])
        app=build.archive_files(last)
        self.assertEqual(app['home/filebrowser/filebrowser'],self.app['app/filebrowser'])
        self.assertIn('home/filebrowser/internal/web/dist/.wh..wh..opq',app)
        self.assertEqual(app['home/filebrowser/internal/web/dist/index.html'],b'new html fixture')
        with tarfile.open(fileobj=io.BytesIO(last)) as t:
            binary=t.getmember('home/filebrowser/filebrowser')
            self.assertEqual((binary.uid,binary.gid,binary.mode),(1000,1000,0o755))

    def test_tampered_base_and_untested_binary_rejected(self):
        for what in ['layer','app']:
            with self.subTest(what=what):
                files,app=copy.deepcopy(self.files),copy.deepcopy(self.app)
                if what=='layer':files['layer']=b'tampered'
                else:app['app/filebrowser']=b'untested'
                with self.assertRaises(ValueError):
                    build.assemble(files,app,base_id=self.base_id,binary_sha=self.binary_sha)

    def test_archive_path_traversal_and_links_rejected(self):
        for name,kind in [('../escape',tarfile.REGTYPE),('/absolute',tarfile.REGTYPE),('link',tarfile.SYMTYPE)]:
            with self.subTest(name=name):
                stream=io.BytesIO()
                with tarfile.open(fileobj=stream,mode='w') as t:
                    m=tarfile.TarInfo(name);m.type=kind;m.linkname='/etc/passwd' if kind==tarfile.SYMTYPE else ''
                    t.addfile(m,io.BytesIO(b''))
                with self.assertRaises(ValueError):build.archive_files(stream.getvalue())

if __name__=='__main__':unittest.main()
