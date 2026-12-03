"""Explicitly opted-in passive lookups. Never connects to indicator hosts."""
import base64
import time
from urllib.parse import quote
import requests
from core import classify

class Intel:
    def __init__(self): self.last_vt = 0.0
    def lookup(self, indicator, vt='', abuse='', otx=''):
        i=classify(indicator)
        if not i: raise ValueError('Invalid indicator')
        v,k=i['value'],i['type']; output={}
        if i['scope']=='Non-global IP': return {'Local policy':{'status':'Skipped non-global IP'}}
        def get(url, headers, params=None):
            try:
                r=requests.get(url,headers=headers,params=params,timeout=(5,15),allow_redirects=False)
                if r.status_code==404: return None, 'Not found'
                if r.status_code==429: return None, 'Rate limited'
                if r.status_code!=200: return None, f'HTTP {r.status_code}'
                return r.json(),'Found'
            except (requests.RequestException,ValueError): return None,'Request failed'
        if vt:
            # Conservative per-session pacing for public API; not a global quota manager.
            delay=15.1-(time.monotonic()-self.last_vt)
            if self.last_vt and delay>0: time.sleep(delay)
            self.last_vt=time.monotonic()
            kind={'IPv4':'ip_addresses','IPv6':'ip_addresses','Domain':'domains','URL':'urls'}.get(k,'files')
            target=base64.urlsafe_b64encode(v.encode()).decode().rstrip('=') if k=='URL' else quote(v,safe='')
            d,status=get(f'https://www.virustotal.com/api/v3/{kind}/{target}',{'x-apikey':vt})
            result={'status':status}
            if d:
                a=d.get('data',{}).get('attributes',{}); stats=a.get('last_analysis_stats',{})
                result.update({'malicious':stats.get('malicious'),'suspicious':stats.get('suspicious'),'last_analysis_date':a.get('last_analysis_date'),'detections':{n:x.get('result') for n,x in a.get('last_analysis_results',{}).items() if x.get('category') in ('malicious','suspicious')}})
            output['VirusTotal']=result
        if abuse and k in ('IPv4','IPv6'):
            d,status=get('https://api.abuseipdb.com/api/v2/check',{'Key':abuse,'Accept':'application/json'},{'ipAddress':v,'maxAgeInDays':90})
            output['AbuseIPDB']={'status':status,**({x:d.get('data',{}).get(x) for x in ('abuseConfidenceScore','totalReports','isp','countryCode')} if d else {})}
        if otx:
            kind={'IPv4':'IPv4','IPv6':'IPv6','Domain':'domain','URL':'url'}.get(k,'file')
            d,status=get(f'https://otx.alienvault.com/api/v1/indicators/{kind}/{quote(v,safe="")}/general',{'X-OTX-API-KEY':otx})
            output['OTX']={'status':status,**({'pulse_count':d.get('pulse_info',{}).get('count'),'pulses':[p.get('name') for p in d.get('pulse_info',{}).get('pulses',[])[:10]]} if d else {})}
        return output or {'Local policy':{'status':'No applicable provider configured'}}
