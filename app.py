import csv
import hmac
import io
import json
import os
from pathlib import Path
import pandas as pd
import streamlit as st
from core import *
from intel import Intel
from forensics import parse_evtx

st.set_page_config(page_title='SOC Workbench',page_icon='🛡️',layout='wide')
def setting(name):
    if os.getenv(name): return os.environ[name]
    try: return str(st.secrets.get(name,''))
    except (FileNotFoundError,KeyError): return ''

password=setting('APP_PASSWORD')
if password and not st.session_state.get('authenticated'):
    st.title('SOC Workbench | Sign in')
    with st.form('login'):
        supplied=st.text_input('Password',type='password'); submitted=st.form_submit_button('Sign in')
    if submitted:
        if hmac.compare_digest(supplied.encode(),password.encode()): st.session_state.authenticated=True; st.rerun()
        else: st.error('Incorrect password.')
    st.stop()

store=Store(os.getenv('SOC_DB_PATH',str(Path(__file__).parent/'data'/'soc.sqlite3')))
if 'intel_engine' not in st.session_state: st.session_state.intel_engine=Intel()
if 'ioc_rows' not in st.session_state: st.session_state.ioc_rows=[]

def show(rows):
    if rows: st.dataframe(pd.DataFrame(rows),hide_index=True,use_container_width=True)
    else: st.info('No records to display.')

def download(rows,name):
    if rows: st.download_button('Download CSV',safe_csv(rows),name,'text/csv',key='csv_'+name)

def pdf_bytes(text):
    from fpdf import FPDF
    pdf=FPDF(); pdf.set_auto_page_break(True,15); pdf.add_page(); pdf.set_font('Helvetica',size=10)
    for line in text.splitlines():
        line=line.encode('latin-1','replace').decode('latin-1')
        pdf.set_x(pdf.l_margin); pdf.multi_cell(0,5,line or ' ')
    return bytes(pdf.output())

with st.sidebar:
    st.title('SOC Workbench')
    st.caption('CSIRT • Analyst workspace • v2.0')
    page=st.radio('Workspace',['Overview','Incident cases','IOC workbench','EVTX forensics','SIEM feed','Shift handover','Settings'])
    st.divider(); st.caption('Local database | PHT (UTC+8)')
    if not password: st.warning('Local demo mode: no password configured. Do not expose to a network.')
    else:
        if st.button('Sign out'):
            st.session_state.clear(); st.rerun()

cases=store.list()
st.title(page)
if page=='Overview':
    st.caption('Incident queue, current priorities and pending ownership.')
    active=[c for c in cases if c['status']!='Closed']; cols=st.columns(4)
    cols[0].metric('Open cases',len(active)); cols[1].metric('P0 / P1',sum(c['priority'] in PRIORITIES[:2] for c in active)); cols[2].metric('Awaiting validation',sum(c['status']=='Awaiting validation' for c in active)); cols[3].metric('Closed',len(cases)-len(active))
    if cases:
        st.subheader('Open case priority distribution')
        st.bar_chart(pd.DataFrame({'priority':PRIORITIES,'cases':[sum(c['priority']==p for c in active) for p in PRIORITIES]}).set_index('priority'))
    st.subheader('Active queue')
    show([{k:c[k] for k in ('id','ticket','title','priority','status','owner','next_action')} for c in active])
    if not cases: st.info('Start in Incident cases to create your first investigation. No sample cases are inserted automatically.')

elif page=='Incident cases':
    mode=st.radio('Action',['Create case','Manage case'],horizontal=True)
    if mode=='Create case':
        impact=st.selectbox('Observed impact / compromise state',IMPACTS)
        recommended=recommend_priority(impact); st.info('Suggested priority: '+recommended+' — analyst validation required.')
        with st.form('create_case',clear_on_submit=True):
            title=st.text_input('Alert / incident title'); a,b=st.columns(2)
            ticket=a.text_input('ServiceNow INC / RITM / reference'); owner=b.text_input('Assigned analyst / owner')
            category=a.selectbox('Category',CATEGORIES); priority=b.selectbox('Analyst-approved priority',PRIORITIES,index=PRIORITIES.index(recommended) if recommended in PRIORITIES else 2)
            asset=st.text_input('Affected host, account or resource'); summary=st.text_area('Initial findings / evidence references'); next_action=st.text_area('Pending action / escalation'); rationale=st.text_area('Priority rationale (required)')
            if st.form_submit_button('Create incident'):
                try: st.success('Created '+store.create(title,category,priority,owner,asset,summary,next_action,ticket,rationale))
                except ValueError as e: st.error(str(e))
    elif cases:
        ids={c['id']:c for c in cases}; cid=st.selectbox('Select case',list(ids),format_func=lambda x:f"{x} | {ids[x]['priority']} | {ids[x]['title']}")
        c,notes,iocs=store.get(cid); st.caption(f"{c['ticket']} • Created {to_pht(c['created'])}")
        st.write(c['summary']); st.write('Affected asset:',c['asset']); st.write('Initial priority rationale:',c['rationale'])
        with st.expander('Suggested response playbook'):
            for step in PLAYBOOKS[c['category']]: st.write('• '+step)
        with st.form('update_'+cid):
            a,b=st.columns(2); status=a.selectbox('Status',STATUSES,index=STATUSES.index(c['status'])); priority=b.selectbox('Priority',PRIORITIES,index=PRIORITIES.index(c['priority'])); owner=a.text_input('Owner',c['owner']); author=b.text_input('Updating analyst'); nxt=st.text_area('Next action',c['next_action']); note=st.text_area('Investigation note / change rationale')
            if st.form_submit_button('Save case update'):
                try: store.update(cid,status,priority,owner,nxt,author,note); st.rerun()
                except ValueError as e: st.error(str(e))
        st.subheader('Investigation timeline'); show([{'PHT':to_pht(n['ts']),'analyst':n['author'],'note':n['body']} for n in notes])
        st.subheader('Attached indicators'); show([{'type':i['type'],'indicator':defang(i['value']) if i['type'] in ('URL','Domain','IPv4') else i['value']} for i in iocs])
        report=case_report(c,notes,iocs); st.download_button('Download incident report (Markdown)',report,cid+'.md','text/markdown')
        if st.button('Prepare PDF report'):
            try: st.session_state['pdf_'+cid]=pdf_bytes(report)
            except Exception as e: st.error('PDF generation failed: '+type(e).__name__)
        if 'pdf_'+cid in st.session_state: st.download_button('Download PDF (last prepared snapshot)',st.session_state['pdf_'+cid],cid+'.pdf','application/pdf')
    else: st.info('No incidents yet. Create one first.')

elif page=='IOC workbench':
    st.caption('Offline extraction, validation, deduplication and hashing. No target URLs are visited.')
    method=st.radio('Input',['Paste text / indicators','CSV intake','File hashing'],horizontal=True)
    if method=='Paste text / indicators':
        raw=st.text_area('Paste suspicious text or indicators',height=180)
        if st.button('Extract indicators'): st.session_state.ioc_rows=extract(raw); st.session_state.pop('enrichment',None)
    elif method=='CSV intake':
        upload=st.file_uploader('CSV (UTF-8)',type=['csv'])
        if upload:
            try:
                columns=next(csv.reader(io.StringIO(upload.getvalue().decode('utf-8-sig')))); a,b=st.columns(2)
                id_col=a.selectbox('ID column',columns,index=columns.index('ID') if 'ID' in columns else 0)
                default='Unusual / Suspicious web link in the spam / scam message'; target_col=b.selectbox('Indicator column',columns,index=columns.index(default) if default in columns else len(columns)-1)
                last=st.text_input('Last processed ID (optional)')
                if st.button('Extract CSV indicators'):
                    st.session_state.ioc_rows,count=extract_csv(upload.getvalue(),id_col,target_col,last); st.session_state.pop('enrichment',None); st.success(f'Processed {count} rows.')
            except (ValueError,UnicodeError,StopIteration,csv.Error) as e: st.error(str(e))
    else:
        file=st.file_uploader('File to hash (processed locally, never executed)')
        if file:
            result=hashes(file.getvalue()); st.json(result)
            if st.button('Add hashes to workbench'): st.session_state.ioc_rows=[classify(v) for v in result.values()]; st.session_state.pop('enrichment',None)
    rows=st.session_state.ioc_rows
    if rows:
        st.subheader(f'{len(rows)} unique indicators')
        display=[{**r,'value':defang(r['value']) if r['type'] in ('URL','Domain','IPv4') else r['value']} for r in rows]; show(display); download(display,'indicators.csv')
        if cases:
            dest=st.selectbox('Attach to case',[c['id'] for c in cases],format_func=lambda x:next(c['title']+' | '+x for c in cases if c['id']==x))
            if st.button('Attach indicators'): st.success(f'Attached {store.attach(dest,rows)} new indicators.')
        st.subheader('Optional external reputation')
        st.warning('Only send approved, non-sensitive indicators. External providers receive the selected IOC. Never send internal hostnames, customer data, tokens, or confidential URLs. No detections does not mean safe.')
        selected=st.multiselect('Select indicators to look up (max 10)',list(range(len(rows))),format_func=lambda x:display[x]['value'],max_selections=10)
        consent=st.checkbox('I am authorized to share these selected indicators with configured providers.')
        if st.button('Run passive reputation lookup',disabled=not consent or not selected):
            with st.spinner('Querying configured providers with conservative pacing...'):
                results=[]
                for idx in selected:
                    row=rows[idx]; info=st.session_state.intel_engine.lookup(row['value'],setting('VT_API_KEY'),setting('ABUSE_API_KEY'),setting('OTX_API_KEY')); results.append({'indicator':display[idx]['value'],'queried_pht':to_pht(now()),'results':info})
                st.session_state.enrichment=results
        if st.session_state.get('enrichment'):
            st.json(st.session_state.enrichment); st.download_button('Download lookup results (JSON)',json.dumps(st.session_state.enrichment,indent=2),'reputation.json','application/json')
    else: st.info('No extracted indicators yet.')

elif page=='EVTX forensics':
    upload=st.file_uploader('Windows EVTX file',type=['evtx'])
    if upload and st.button('Parse event log'):
        try:
            st.session_state.evtx_result=parse_evtx(upload.getvalue()); st.session_state.evtx_hash=hashes(upload.getvalue())['SHA256']
        except Exception as e: st.error('EVTX parse failed: '+type(e).__name__)
    if 'evtx_result' in st.session_state:
        rows,errors,truncated=st.session_state.evtx_result; st.caption(f'Parsed {len(rows)} records | skipped malformed: {errors} | truncated: {truncated} | SHA256: {st.session_state.evtx_hash}')
        eids=st.multiselect('Event IDs',sorted({r['event_id'] for r in rows})); keyword=st.text_input('Literal keyword (host, user, IP, process)')
        filtered=[r for r in rows if (not eids or r['event_id'] in eids) and keyword.casefold() in json.dumps(r,ensure_ascii=False).casefold()]; show(filtered[:5000]); st.caption('Display limited to 5,000 matching records; CSV includes all matching parsed records. ATT&CK hints are not confirmed techniques.'); download(filtered,'evtx_timeline.csv')

elif page=='SIEM feed':
    st.caption('Read-only Supabase endpoint_logs feed. The included agent generates synthetic data, not actual Windows telemetry.')
    if st.button('Refresh latest 100 events'):
        if not setting('SUPABASE_URL') or not setting('SUPABASE_KEY'): st.warning('Configure SUPABASE_URL and SUPABASE_KEY first.')
        else:
            try:
                from supabase import create_client
                client=create_client(setting('SUPABASE_URL'),setting('SUPABASE_KEY')); st.session_state.siem=client.table('endpoint_logs').select('*').order('timestamp',desc=True).limit(100).execute().data
            except Exception as e: st.error('Feed unavailable: '+type(e).__name__)
    if 'siem' in st.session_state:
        rows=st.session_state.siem; show(rows); download(rows,'endpoint_logs.csv')

elif page=='Shift handover':
    st.caption('Open incidents, pending actions and current case owners. Closed incidents are excluded.')
    text=handover(cases); st.code(text,language=None); st.download_button('Download handover',text,'shift_handover.md','text/markdown')

else:
    st.write('Configuration is loaded from environment variables or .streamlit/secrets.toml. Values are never displayed.')
    show([{'setting':key,'configured':bool(setting(key))} for key in ['APP_PASSWORD','SUPABASE_URL','SUPABASE_KEY','VT_API_KEY','ABUSE_API_KEY','OTX_API_KEY']]); st.write('Local case data is stored in SQLite. No enterprise RBAC, encryption at rest, or immutable audit logging is included. Do not use with production evidence until approved.')
