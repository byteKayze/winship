"""Independent native CLI tests on original linker-built fixtures. Never execute PE targets."""
import json, os, pathlib, shutil, subprocess, sys, tempfile
bin=pathlib.Path(sys.argv[1]).resolve(); src=pathlib.Path(sys.argv[2]).resolve()
checks=0
def run(args, expected):
    global checks
    p=subprocess.run([str(bin),*map(str,args)],capture_output=True,timeout=10)
    assert p.returncode==expected,(args,p.returncode,expected,p.stdout,p.stderr)
    j=json.loads(p.stdout)
    assert j['schema_version']==1
    if 'exit_code' in j: assert j['exit_code']==expected
    checks+=1
    return j
def contains(j,status,module=None):
    assert any(x['status']==status and (module is None or x['module'].lower()==module) for x in j['findings']), j
with tempfile.TemporaryDirectory(prefix='winship-qa-') as tmp:
    base=pathlib.Path(tmp)
    def create(name,files):
        d=base/name; d.mkdir()
        for dst,source in files.items():
            f=d/dst;f.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src/source,f)
        return d
    def check(d,rc,*flags):
        return run(['check',d,'--entry','app.exe',*flags,'--json'],rc)
    good=create('good',{'app.exe':'app.exe','sample.dll':'sample.dll'})
    j=check(good,0);contains(j,'bundled','sample.dll')
    assert j['machine']=='x64' and j['inventory']['pe_files']==2
    assert j==check(good,0)
    missing=create('missing',{'app.exe':'app.exe'})
    contains(check(missing,2),'unverified','sample.dll')
    empty=base/'empty';empty.mkdir()
    contains(check(missing,3,'--target-dir',empty),'missing','sample.dll')
    target=create('target',{'SAMPLE.DLL':'sample.dll'})
    contains(check(missing,0,'--target-dir',target),'external_profile','sample.dll')
    wrong_arch=create('wrongarch',{'app.exe':'app.exe','sample.dll':'sample-x86.dll'})
    contains(check(wrong_arch,3),'wrong_arch','sample.dll')
    wrong_export=create('wrongexport',{'app.exe':'app.exe','sample.dll':'sample-wrong-export.dll'})
    contains(check(wrong_export,3),'missing_symbol','sample.dll')
    forward=create('forward',{'app.exe':'app.exe','sample.dll':'sample-forward.dll','other.dll':'other.dll'})
    j=check(forward,0);contains(j,'bundled','sample.dll');assert any('sample.dll -> other.dll' in f['detail'] for f in j['findings'])
    forwarded_missing=create('forwardmissing',{'app.exe':'app.exe','sample.dll':'sample-forward.dll'})
    j=check(forwarded_missing,2);contains(j,'unverified','sample.dll');assert any('Forwarder to other.dll' in f['detail'] for f in j['findings'])
    hidden=create('subdir',{'app.exe':'app.exe','libs/sample.dll':'sample.dll'})
    contains(check(hidden,2),'unverified','sample.dll')
    contains(check(hidden,0,'--search-dir','libs'),'bundled','sample.dll')
    if os.name!='nt':
        clash=create('clash',{'app.exe':'app.exe','sample.dll':'sample.dll','SAMPLE.DLL':'sample.dll'})
        contains(check(clash,3),'ambiguous','sample.dll')
        linked=create('linked',{'app.exe':'app.exe'})
        (linked/'sample.dll').symlink_to(src/'sample.dll')
        assert 'error' in check(linked,2)
    broken=create('broken',{'app.exe':'app.exe','sample.dll':'sample.dll'})
    (broken/'sample.dll').write_bytes(b'MZ'+b'\x00'*10)
    assert 'error' in check(broken,2)
    for count in (1,32,63,512,1024):
        t=base/f'cut{count}.dll'
        t.write_bytes((src/'sample.dll').read_bytes()[:count])
        assert 'error' in run(['inspect',t,'--json'],2)
    img=run(['inspect',src/'app.exe','--json'],0)
    assert img['machine']=='x64' and img['imports']==[{'module':'sample.dll','kind':'normal','symbols':[{'name':'value'}]}]
    dll=run(['inspect',src/'sample.dll','--json'],0)
    assert {'symbol':{'name':'value'},'target':{'type':'address'}} in dll['exports']
    assert {'symbol':{'ordinal':1},'target':{'type':'address'}} in dll['exports']
    dll32=run(['inspect',src/'sample-x86.dll','--json'],0); assert dll32['machine']=='x86'
    fwd=run(['inspect',src/'sample-forward.dll','--json'],0)
    assert {'symbol':{'name':'value'},'target':{'type':'forward','module':'other.dll','symbol':{'name':'value'}}} in fwd['exports']
    assert 'error' in run(['check',good,'--entry','../app.exe','--json'],2)
    golden=subprocess.run([str(bin),'check',str(good),'--entry','app.exe'],capture_output=True,timeout=10)
    assert golden.returncode==0 and b'SCOPE PASS' in golden.stdout and b'\x1b' not in golden.stdout
    checks+=1
print(f'{checks}/{checks} independent CLI and real PE metadata checks passed')
