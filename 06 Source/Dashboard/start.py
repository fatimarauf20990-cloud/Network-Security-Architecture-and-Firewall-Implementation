import pathlib,os,subprocess as sp,time,re,json,http.client
home=pathlib.Path.home()
root=home/'.local/share/group16-live'
root.mkdir(exist_ok=True,parents=True)
out=open(root/'status.txt','w',buffering=1)
def log(*args):print(*args,file=out)
os.environ['XDG_RUNTIME_DIR']='/run/user/'+str(os.getuid())
os.environ['DBUS_SESSION_BUS_ADDRESS']='unix:path='+os.environ['XDG_RUNTIME_DIR']+'/bus'
name='group16-live'
app=root/'console.py'
url='http://127.0.0.1:18716/'
assert ip+'/24' in sp.check_output(['ip','-br','-4','addr'],text=True)
def run(*a):
 p=sp.run(a,capture_output=True,text=True,timeout=12);log(a[0],p.returncode,p.stderr[:100]);return p.returncode
def call(path,token=None):
 c=http.client.HTTPConnection('127.0.0.1',18716,timeout=10);c.request('POST' if token else 'GET',path,headers={'X-Lab':token} if token else {});r=c.getresponse();assert r.status==200;return r.read().decode()
run('systemd-run','--user','--collect','--unit='+name,'/usr/bin/python3',str(app),role)
time.sleep(1)
page=call('/')
assert ip in page and 'Test server website' in page
token=re.search("'X-Lab':'([a-f0-9]+)'",page)[1]
log(json.loads(call('/test/web',token))[0])
log('csv',len(call('/results.csv')))
launcher=root/'open.sh'
launcher.write_text('#!/bin/sh\nsystemctl --user is-active --quiet group16-live || systemd-run --user --collect --unit=group16-live /usr/bin/python3 '+str(app)+' '+role+'\nsleep 1\nexec firefox --new-window '+url+'\n')
applications=home/'.local/share/applications'
applications.mkdir(parents=True,exist_ok=True)
(applications/'group16-live.desktop').write_text('[Desktop Entry]\nType=Application\nName=Group16 Live Tests\nIcon=network-workgroup\nExec=/bin/sh '+str(launcher)+'\n')
run('systemd-run','--user','--collect','/usr/bin/firefox','--new-window',url)
