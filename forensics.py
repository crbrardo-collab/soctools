import json
import os
import tempfile
from core import EVENTS,to_pht

def attr(obj, name):
    if not isinstance(obj,dict): return ''
    return obj.get('#attributes',{}).get(name,obj.get('@'+name,''))

def normalize(data):
    event=data.get('Event',{}); sys=event.get('System',{}); eid=sys.get('EventID','')
    if isinstance(eid,dict): eid=eid.get('#text','')
    eid=str(eid); provider=attr(sys.get('Provider',{}),'Name'); channel=sys.get('Channel','')
    known=EVENTS.get(eid,('Unmapped event','Review source context'))
    # Event IDs are provider-specific. Do not label arbitrary Application events as Sysmon/Security.
    expected= ('Sysmon' in provider if eid in ('1','3','11','13','22') else 'PowerShell' in provider if eid in ('4103','4104') else 'Security-Auditing' in provider or 'Eventlog' in provider if eid=='1102' else 'Security-Auditing' in provider)
    desc,hint=known if expected else ('Unmapped event','Review provider and source context')
    ts=attr(sys.get('TimeCreated',{}),'SystemTime')
    return {'timestamp_utc':ts,'timestamp_pht':to_pht(ts),'event_id':eid,'provider':provider,'channel':channel,'hostname':sys.get('Computer',''),'record_id':sys.get('EventRecordID',''),'description':desc,'investigation_hint':hint,'details':json.dumps({'EventData':event.get('EventData',{}),'UserData':event.get('UserData',{})},ensure_ascii=False)}

def parse_evtx(data,limit=50000):
    from evtx import PyEvtxParser
    path=None; rows=[]; errors=0; truncated=False
    try:
        with tempfile.NamedTemporaryFile(suffix='.evtx',delete=False) as f: path=f.name; f.write(data)
        for idx,record in enumerate(PyEvtxParser(path).records_json()):
            if idx>=limit: truncated=True; break
            try: rows.append(normalize(json.loads(record['data'])))
            except (ValueError,TypeError,AttributeError,KeyError): errors+=1
    finally:
        if path: os.unlink(path)
    return rows,errors,truncated
