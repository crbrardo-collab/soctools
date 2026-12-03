"""Synthetic event generator; not a real endpoint collector."""
import argparse
import os
import random
import time
from datetime import datetime,timezone
import requests
from dotenv import load_dotenv

EVENT_TYPES=[(4688,{'process':'powershell.exe','parent':'cmd.exe','user':'DEMO'}),(4624,{'logon_type':3,'ip_address':'192.0.2.15','user':'DEMO'}),(1102,{'user':'DEMO','status':'Simulated log cleared'}),(4625,{'logon_type':3,'ip_address':'192.0.2.40','user':'DEMO'})]

def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--count',type=int,default=10); parser.add_argument('--interval',type=float,default=4); parser.add_argument('--send',action='store_true',help='Explicitly send synthetic records to configured Supabase test project'); args=parser.parse_args()
    if not 1<=args.count<=1000 or args.interval<1: parser.error('count must be 1-1000 and interval >= 1 second')
    load_dotenv(); url=os.getenv('SUPABASE_URL',''); key=os.getenv('SUPABASE_KEY','')
    if args.send and (not url.startswith('https://') or not key): parser.error('HTTPS SUPABASE_URL and SUPABASE_KEY required')
    for n in range(args.count):
        eid,detail=random.choice(EVENT_TYPES); payload={'hostname':'DEMO-SOC-01','event_id':eid,'timestamp':datetime.now(timezone.utc).isoformat(),'details':{**detail,'synthetic':True}}
        if args.send:
            try:
                res=requests.post(url.rstrip('/')+'/rest/v1/endpoint_logs',headers={'apikey':key,'Authorization':'Bearer '+key,'Prefer':'return=minimal'},json=payload,timeout=(5,10),allow_redirects=False)
                print('Synthetic event',eid,'HTTP',res.status_code)
            except requests.RequestException: print('Synthetic event send failed')
        else: print(payload)
        if n+1<args.count: time.sleep(args.interval)
if __name__=='__main__': main()
