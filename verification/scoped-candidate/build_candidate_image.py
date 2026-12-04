#!/usr/bin/env python3
"""Offline OCI/Docker image assembly. No daemon, production files or network.

Keep the exact quota1 runtime layers/config, append only the tested application
and frontend. The default CLI pins both input archives and the source revision.
"""
import copy
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
import zipfile

BASE_ZIP_SHA = '3a96687e04c42ac7617f34f1e740b4cf7d77e5705f3a28ebf08b39685fac02e1'
BASE_ID = '4032e9fbb632fab82c409fb9c30a0481ab048753520f760b4a7ea05ea83bcca2'
ROOTFS_SHA = 'fee478fbf69963677a3926a21d3092921998d42ae28539f510e7330e5535c028'
BINARY_SHA = '64aab5cc41fa51d9e69eba4f816877a02f55bd63184500e722506841c94ea25b'
REVISION = '51e7efb8529cde4a75f8958d5fe4005141849ed1'
TAG = 'leon/filebrowser:v2.1.0-stable-quota1-qsm1'
CREATED = '2026-12-03T22:00:00Z'
EPOCH = int(datetime.datetime.fromisoformat(CREATED.replace('Z', '+00:00')).timestamp())

def sha(data):
    return hashlib.sha256(data).hexdigest()

def encoded(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()

def compressed(image):
    stream = io.BytesIO()
    with gzip.GzipFile(fileobj=stream, mode='wb', filename='', mtime=0, compresslevel=6) as output:
        output.write(image)
    return stream.getvalue()

def publish(path, data):
    """Publish a complete file exclusively; never leave a partial final name."""
    import resource
    limit = resource.getrlimit(resource.RLIMIT_FSIZE)[0]
    if limit != resource.RLIM_INFINITY and len(data) > limit:
        raise ValueError('artifact exceeds existing job file-size limit')
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '-', suffix='.incomplete', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        if sha(Path(temporary).read_bytes()) != sha(data):
            raise ValueError('artifact writeback mismatch')
        os.link(temporary, path)  # Fails safely if the destination already exists.
    finally:
        os.unlink(temporary)  # Only the temporary file created by this call.

def add(tar, name, data, mode=0o644, uid=0, gid=0):
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.uid, info.gid, info.mtime = len(data), mode, uid, gid, EPOCH
    tar.addfile(info, io.BytesIO(data))

def archive_files(data):
    result = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:*') as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if path.is_absolute() or '..' in path.parts:
                raise ValueError('unsafe archive path')
            if member.isdir():
                continue
            if not member.isfile() or member.name in result:
                raise ValueError('non-regular or duplicate archive entry')
            result[member.name] = archive.extractfile(member).read()
    return result

def assemble(base_files, app_files, *, base_id=BASE_ID, binary_sha=BINARY_SHA):
    manifest = json.loads(base_files['manifest.json'])
    if len(manifest) != 1:
        raise ValueError('one base image required')
    original = manifest[0]
    cfg_bytes = base_files[original['Config']]
    if sha(cfg_bytes) != base_id:
        raise ValueError('base image identity mismatch')
    cfg = json.loads(cfg_bytes)
    layers = original['Layers']
    diff_ids = cfg['rootfs']['diff_ids']
    if cfg['architecture'] != 'amd64' or cfg['os'] != 'linux' or len(layers) != len(diff_ids):
        raise ValueError('unexpected platform/layer count')
    for path, digest in zip(layers, diff_ids):
        if digest != 'sha256:' + sha(base_files[path]):
            raise ValueError('base layer mismatch')
    runtime = cfg['config']
    if runtime.get('WorkingDir') != '/home/filebrowser' or runtime.get('Entrypoint') != ['./filebrowser']:
        raise ValueError('unexpected runtime contract')
    if sha(app_files['app/filebrowser']) != binary_sha:
        raise ValueError('tested binary mismatch')
    prefix = 'app/internal/web/dist/'
    assets = {k[len(prefix):]: v for k, v in app_files.items() if k.startswith(prefix)}
    if 'index.html' not in assets or not any(k.startswith('assets/') for k in assets):
        raise ValueError('frontend incomplete')
    overlay = io.BytesIO()
    with tarfile.open(fileobj=overlay, mode='w', format=tarfile.PAX_FORMAT) as tar:
        add(tar, 'home/filebrowser/filebrowser', app_files['app/filebrowser'], 0o755, 1000, 1000)
        # OCI opaque directory marker prevents obsolete base assets surviving.
        add(tar, 'home/filebrowser/internal/web/dist/.wh..wh..opq', b'', uid=1000, gid=1000)
        for name, data in sorted(assets.items()):
            add(tar, 'home/filebrowser/internal/web/dist/' + name, data, uid=1000, gid=1000)
    layer = overlay.getvalue()
    layer_digest = sha(layer)
    new_cfg = copy.deepcopy(cfg)
    new_cfg['created'] = CREATED
    new_cfg['rootfs']['diff_ids'].append('sha256:' + layer_digest)
    new_cfg.setdefault('history', []).append({'created': CREATED, 'created_by': 'offline scoped-user-manager overlay ' + REVISION})
    base_manifest_digest = None
    if 'index.json' in base_files:
        descriptor = json.loads(base_files['index.json'])['manifests'][0]
        base_manifest_digest = descriptor['digest']
        base_manifest_bytes = base_files['blobs/sha256/' + base_manifest_digest.split(':')[1]]
        if 'sha256:' + sha(base_manifest_bytes) != base_manifest_digest:
            raise ValueError('base OCI manifest mismatch')
        if json.loads(base_manifest_bytes)['config']['digest'] != 'sha256:' + base_id:
            raise ValueError('base OCI config mismatch')
    labels = new_cfg['config'].setdefault('Labels', {})
    labels.update({'org.opencontainers.image.revision': REVISION,
                   'org.opencontainers.image.source': 'https://github.com/Leon-Digital/filebrowser',
                   'org.opencontainers.image.version': 'v2.1.0-stable-quota1-qsm1',
                   'org.opencontainers.image.base.name': 'leon/filebrowser:v2.1.0-stable-quota1',
                   'de.leon.quantum.base-image-id': 'sha256:' + base_id,
                   'de.leon.quantum.limitations': 'immutable-logins; static-cgo-mupdf; production-approval-required'})
    if base_manifest_digest is not None:
        labels['org.opencontainers.image.base.digest'] = base_manifest_digest
    config_data = encoded(new_cfg)
    image_id = sha(config_data)
    new_layer_path, cfg_path = 'blobs/sha256/' + layer_digest, 'blobs/sha256/' + image_id
    manifest_layers = []
    for path in layers:
        manifest_layers.append({'mediaType': 'application/vnd.oci.image.layer.v1.tar', 'digest': 'sha256:' + sha(base_files[path]), 'size': len(base_files[path])})
    manifest_layers.append({'mediaType': 'application/vnd.oci.image.layer.v1.tar', 'digest': 'sha256:' + layer_digest, 'size': len(layer)})
    oci_manifest = encoded({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                            'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': 'sha256:' + image_id, 'size': len(config_data)}, 'layers': manifest_layers})
    manifest_digest = sha(oci_manifest)
    blobs = {path: base_files[path] for path in set(layers)}
    blobs.update({cfg_path: config_data, new_layer_path: layer, 'blobs/sha256/' + manifest_digest: oci_manifest})
    blobs['manifest.json'] = encoded([{'Config': cfg_path, 'RepoTags': [TAG], 'Layers': layers + [new_layer_path]}])
    blobs['oci-layout'] = encoded({'imageLayoutVersion': '1.0.0'})
    blobs['index.json'] = encoded({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json', 'manifests': [
        {'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': 'sha256:' + manifest_digest, 'size': len(oci_manifest),
         'annotations': {'org.opencontainers.image.ref.name': TAG}}]})
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode='w', format=tarfile.PAX_FORMAT) as tar:
        for name, data in sorted(blobs.items()):
            add(tar, name, data)
    # All runtime values except additive labels remain exactly unchanged.
    before, after = copy.deepcopy(runtime), copy.deepcopy(new_cfg['config'])
    before.pop('Labels', None); after.pop('Labels', None)
    assert before == after
    return archive.getvalue(), {'tag': TAG, 'source_commit': REVISION, 'base_image_id': 'sha256:' + base_id,
        'base_oci_manifest_digest': base_manifest_digest,
        'image_id': 'sha256:' + image_id, 'oci_manifest_digest': 'sha256:' + manifest_digest,
        'registry_repo_digest': None, 'overlay_diff_id': 'sha256:' + layer_digest,
        'binary_sha256': binary_sha, 'frontend_files': len(assets), 'runtime_config_preserved': True,
        'reproducibility': 'fixed input bytes and fixed archive metadata; no rebuild of tested application',
        'production_approved': False}

def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base_zip', type=Path)
    parser.add_argument('tested_rootfs', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    if not args.output.name.endswith('.tar.gz'):
        raise SystemExit('COMPRESSED_TAR_OUTPUT_REQUIRED')
    base_zip, rootfs = args.base_zip.read_bytes(), args.tested_rootfs.read_bytes()
    if sha(base_zip) != BASE_ZIP_SHA or sha(rootfs) != ROOTFS_SHA:
        raise SystemExit('INPUT_HASH_MISMATCH')
    with zipfile.ZipFile(io.BytesIO(base_zip)) as archive:
        if archive.namelist() != ['stable-quota-image.tar']:
            raise SystemExit('UNEXPECTED_BASE_ZIP')
        base = archive_files(archive.read('stable-quota-image.tar'))
    app = archive_files(rootfs)
    image, evidence = assemble(base, app)
    # Verify a second assembly byte-for-byte, rather than repeat compilers/tests.
    again, second = assemble(base, app)
    if image != again:
        raise SystemExit('NONDETERMINISTIC_IMAGE')
    # Read the completed archive and verify descriptors/config/layer bytes.
    files = archive_files(image)
    entry = json.loads(files['index.json'])['manifests'][0]
    assert sha(files['blobs/sha256/' + entry['digest'].split(':')[1]]) == entry['digest'].split(':')[1]
    assert sha(files['blobs/sha256/' + evidence['image_id'].split(':')[1]]) == evidence['image_id'].split(':')[1]
    packed = compressed(image)
    if compressed(again) != packed or gzip.decompress(packed) != image:
        raise SystemExit('COMPRESSED_ARCHIVE_MISMATCH')
    evidence.update(archive_sha256=sha(packed), archive_bytes=len(packed),
                    uncompressed_bytes=len(image), archive_format='gzip-compressed Docker/OCI tar')
    publish(args.output, packed)
    evidence_path = args.output.with_name(args.output.name[:-7] + '.json')
    publish(evidence_path, json.dumps(evidence, indent=2).encode() + b'\n')
    print(json.dumps(evidence, indent=2))

if __name__ == '__main__':
    main()
