"""Offline-first SOC workflows. No network activity on import."""
import csv
import hashlib
import io
import ipaddress
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

PHT = timezone(timedelta(hours=8))
PRIORITIES = ['P0 - Critical', 'P1 - High', 'P2 - Medium', 'P3 - Low']
STATUSES = ['New', 'Investigating', 'Awaiting validation', 'Contained', 'Monitoring', 'Closed']
CATEGORIES = ['Malware / EDR', 'Phishing', 'Identity / IAM', 'Cloud / AWS', 'Network / WAF', 'Data exposure', 'Vulnerability', 'Other']
EVENTS = {
 '1102': ('Audit log cleared', 'Review T1070.001 if unauthorized'),
 '4624': ('Successful logon', 'Review T1078 only with suspicious context'),
 '4625': ('Failed logon', 'Review T1110 if pattern supports brute force'),
 '4648': ('Explicit credentials', 'Review account and logon context'),
 '4672': ('Special privileges assigned', 'Review privileged account context'),
 '4688': ('Process creation', 'Review process, parent and command line'),
 '4697': ('Service installed', 'Review T1543.003 if unauthorized'),
 '4698': ('Scheduled task created', 'Review T1053.005 if unauthorized'),
 '4103': ('PowerShell module logging', 'Review T1059.001 if malicious'),
 '4104': ('PowerShell script block logging', 'Review T1059.001 if malicious'),
 '1': ('Process creation', 'Review process and command line'),
 '3': ('Network connection', 'Review destination and process context'),
 '11': ('File created', 'Review path, process and hash'),
 '13': ('Registry value set', 'Review T1112 if unauthorized'),
 '22': ('DNS query', 'Review queried domain and process'),
}
PLAYBOOKS = {
 'Malware / EDR': ['Collect detection, hash, path, process tree and command line.', 'Confirm execution, persistence, network activity and scope.', 'Coordinate approved host isolation or hash blocking if warranted.', 'Preserve evidence before remediation; verify clean state.'],
 'Phishing': ['Preserve original email and headers; inspect sender, Reply-To and authentication.', 'Extract defanged IOCs offline; assess recipients and click activity.', 'Check sign-in activity and mailbox rules; coordinate session revocation if warranted.', 'Coordinate approved mail purge and indicator blocking.'],
 'Identity / IAM': ['Review sign-in source, MFA, device, privilege and affected identity.', 'Correlate successful/failed logons, session activity and account changes.', 'Coordinate approved session revocation, credential rotation or account restriction.', 'Validate legitimate access and document recovery.'],
 'Cloud / AWS': ['Preserve CloudTrail events, principal ARN, source IP and time range.', 'Identify successful vs denied API calls, role assumptions and affected resources.', 'Assess IAM permissions and credential/session exposure; coordinate approved containment.', 'Validate resource changes, access restrictions and business impact.'],
 'Network / WAF': ['Validate source/destination, port, action, request and response.', 'Correlate firewall/WAF with application and endpoint logs.', 'Assess exposure and service impact; coordinate scoped approved blocks.', 'Verify enforcement and monitor for recurrence.'],
 'Data exposure': ['Identify data classification, affected scope and evidence.', 'Preserve access, transfer and audit records.', 'Escalate through authorized incident, privacy and legal channels.', 'Coordinate containment and document confirmed versus suspected exposure.'],
 'Vulnerability': ['Verify asset, version, exposure and vulnerability applicability.', 'Determine exploitation evidence and compensating controls.', 'Coordinate patching or mitigation through change management.', 'Verify remediation and monitor for exploitation.'],
 'Other': ['Validate alert and identify affected asset and owner.', 'Preserve evidence and assess impact and scope.', 'Coordinate approved containment if necessary.', 'Document findings and recovery verification.'],
}

def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

def to_pht(value):
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if dt.tzinfo is None:
            return 'Unspecified timezone: ' + str(value)
        return dt.astimezone(PHT).strftime('%Y-%m-%d %H:%M:%S PHT')
    except (ValueError, TypeError):
        return str(value or '')

def recommend_priority(impact):
    return {
      'Confirmed major compromise / critical service disruption / sensitive data breach': PRIORITIES[0],
      'Suspected major compromise / potential sensitive data breach / targeted VIP phishing': PRIORITIES[1],
      'Limited compromise / non-critical degradation / significant policy violation': PRIORITIES[2],
      'Failed activity / isolated quarantined malware / minor policy violation': PRIORITIES[3],
    }.get(impact, 'Needs assessment')

IMPACTS = ['Unknown / insufficient evidence', 'Confirmed major compromise / critical service disruption / sensitive data breach', 'Suspected major compromise / potential sensitive data breach / targeted VIP phishing', 'Limited compromise / non-critical degradation / significant policy violation', 'Failed activity / isolated quarantined malware / minor policy violation']

def refang(value):
    value = value.strip().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    return re.sub(r'^hxxp(s?)://', r'http\1://', value, flags=re.I)

def defang(value):
    return re.sub(r'^http(s?)://', r'hxxp\1://', value.replace('.', '[.]'), flags=re.I)

def domain(value):
    try:
        name = value.rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError:
        return None
    labels = name.split('.')
    if len(name) > 253 or len(labels) < 2 or not re.search('[a-z]', labels[-1]): return None
    if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels): return None
    return name

def classify(value):
    v = refang(str(value))
    if not v or len(v)>4096 or any(c.isspace() or ord(c)<32 for c in v): return None
    try:
        ip = ipaddress.ip_address(v)
        if getattr(ip, 'scope_id', None): return None
        return {'type': 'IPv4' if ip.version == 4 else 'IPv6', 'value': str(ip), 'scope': 'Global IP' if ip.is_global else 'Non-global IP'}
    except ValueError: pass
    for length, kind in [(32,'MD5'), (40,'SHA1'), (64,'SHA256')]:
        if re.fullmatch(r'[a-fA-F0-9]{'+str(length)+'}', v): return {'type': kind, 'value': v.lower(), 'scope':'Hash'}
    if re.match(r'^https?://', v, re.I):
        try:
            p = urlsplit(v); host = p.hostname
            if not host or p.username is not None or p.password is not None or '\\' in v: return None
            port = p.port
            try:
                addr = ipaddress.ip_address(host)
                host = '['+str(addr)+']' if addr.version == 6 else str(addr)
                scope = 'Global IP' if addr.is_global else 'Non-global IP'
            except ValueError:
                host = domain(host)
                if not host: return None
                scope = 'Hostname - sensitivity unverified'
            netloc = host + (':'+str(port) if port is not None else '')
            return {'type':'URL','value':urlunsplit((p.scheme.lower(), netloc, p.path, p.query, p.fragment)), 'scope':scope}
        except ValueError: return None
    if '/' in v and not re.match(r'^[a-z][a-z0-9+.-]*:', v, re.I):
        host = v.split('/', 1)[0]
        if domain(host):
            inferred = classify('https://' + v)
            if inferred: inferred['scope'] += '; HTTPS scheme inferred'
            return inferred
    d = domain(v)
    if d: return {'type':'Domain','value':d,'scope':'Hostname - sensitivity unverified'}
    return None

TOKEN = re.compile(r'(?i)(?:h(?:tt|xx)ps?://[^\s<>"\']+|(?<![\w@])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?!\w)|(?<![\w@])(?:[a-f0-9]*:){2,}[a-f0-9:.]+|(?<![\w@])(?:[a-z0-9-]+(?:\[\.\]|\(\.\)|\.))+(?:[a-z0-9-]+)(?:/[^\s<>"\']*)?)')
def extract(text):
    result = {}
    for line in str(text).splitlines():
        whole = classify(line.strip())
        candidates = [whole] if whole else [classify(m.group().rstrip('.,;!?)]}')) for m in TOKEN.finditer(line)]
        for item in candidates:
            if item:
                result[(item['type'],item['value'])] = item
    return list(result.values())

def extract_csv(data, id_column, target_column, last_id=''):
    reader = csv.DictReader(io.StringIO(data.decode('utf-8-sig'), newline=''))
    if not reader.fieldnames or id_column not in reader.fieldnames or target_column not in reader.fieldnames:
        raise ValueError('Select valid CSV columns.')
    rows = list(reader)
    if last_id.strip():
        matches = [i for i,r in enumerate(rows) if str(r.get(id_column,'')).strip() == last_id.strip()]
        if len(matches)!=1: raise ValueError('Last ID must match exactly one row; no rows processed.')
        rows = rows[matches[0]+1:]
    found = {}
    for row in rows:
        for item in extract(row.get(target_column) or ''):
            key = (item['type'],item['value'])
            if key not in found: found[key] = dict(item, source_ids=[])
            rid = str(row.get(id_column,'') or '')
            if rid not in found[key]['source_ids']: found[key]['source_ids'].append(rid)
    return list(found.values()), len(rows)

def hashes(data):
    return {'MD5':hashlib.md5(data).hexdigest(), 'SHA1':hashlib.sha1(data).hexdigest(), 'SHA256':hashlib.sha256(data).hexdigest()}

class Store:
    def __init__(self, path):
        self.path = Path(path); self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, title TEXT NOT NULL, category TEXT NOT NULL, priority TEXT NOT NULL, status TEXT NOT NULL, owner TEXT NOT NULL, asset TEXT NOT NULL, summary TEXT NOT NULL, next_action TEXT NOT NULL, updated TEXT NOT NULL, created TEXT NOT NULL, ticket TEXT NOT NULL, rationale TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), ts TEXT NOT NULL, author TEXT NOT NULL, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS indicators(case_id TEXT NOT NULL REFERENCES cases(id), type TEXT NOT NULL, value TEXT NOT NULL, ts TEXT NOT NULL, PRIMARY KEY(case_id,type,value));''')
    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.path, timeout=10); db.row_factory=sqlite3.Row; db.execute('PRAGMA foreign_keys=ON')
        try:
            with db: yield db
        finally: db.close()
    def create(self, title, category, priority, owner, asset, summary, next_action, ticket, rationale):
        if not title.strip() or not owner.strip() or not rationale.strip(): raise ValueError('Title, owner and priority rationale are required.')
        if category not in CATEGORIES or priority not in PRIORITIES: raise ValueError('Invalid category or priority.')
        cid='SOC-'+uuid4().hex[:12].upper(); stamp=now()
        with self.connect() as db:
            db.execute('INSERT INTO cases VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',(cid,title.strip(),category,priority,'New',owner,asset,summary,next_action,stamp,stamp,ticket,rationale))
            db.execute('INSERT INTO notes(case_id,ts,author,body) VALUES (?,?,?,?)',(cid,stamp,owner,'Case created. Priority rationale: '+rationale))
        return cid
    def list(self):
        with self.connect() as db: return [dict(x) for x in db.execute('SELECT * FROM cases ORDER BY priority,updated DESC')]
    def get(self,cid):
        with self.connect() as db:
            case=db.execute('SELECT * FROM cases WHERE id=?',(cid,)).fetchone()
            if not case: raise ValueError('Case not found.')
            return dict(case),[dict(x) for x in db.execute('SELECT * FROM notes WHERE case_id=? ORDER BY id',(cid,))],[dict(x) for x in db.execute('SELECT * FROM indicators WHERE case_id=? ORDER BY ts',(cid,))]
    def update(self,cid,status,priority,owner,next_action,author,note):
        if status not in STATUSES or priority not in PRIORITIES or not owner.strip() or not author.strip() or not note.strip(): raise ValueError('Valid fields and a change note are required.')
        with self.connect() as db:
            old=db.execute('SELECT * FROM cases WHERE id=?',(cid,)).fetchone()
            if not old: raise ValueError('Case not found.')
            stamp=now(); db.execute('UPDATE cases SET status=?,priority=?,owner=?,next_action=?,updated=? WHERE id=?',(status,priority,owner,next_action,stamp,cid))
            changes=f"Status: {old['status']} -> {status}; priority: {old['priority']} -> {priority}; owner: {old['owner']} -> {owner}; next action: {old['next_action']} -> {next_action}."
            db.execute('INSERT INTO notes(case_id,ts,author,body) VALUES (?,?,?,?)',(cid,stamp,author,changes+'\n'+note))
    def attach(self,cid,items):
        with self.connect() as db:
            stamp=now(); n=0
            for item in items:
                normalized=classify(item['value'])
                if normalized:
                    cur=db.execute('INSERT OR IGNORE INTO indicators VALUES (?,?,?,?)',(cid,normalized['type'],normalized['value'],stamp)); n+=cur.rowcount
            if n: db.execute('UPDATE cases SET updated=? WHERE id=?',(stamp,cid))
        return n

def case_report(case,notes,indicators):
    lines=[f"# Incident report — {case['id']}",f"Generated: {to_pht(now())}",f"Title: {case['title']}",f"Ticket: {case['ticket'] or 'Not assigned'}",f"Priority: {case['priority']}",f"Initial priority rationale: {case['rationale']}",f"Status: {case['status']}",f"Owner: {case['owner']}",f"Category: {case['category']}",f"Affected assets: {case['asset']}",f"Created: {to_pht(case['created'])}",f"Updated: {to_pht(case['updated'])}",'\n## Findings',case['summary'],'\n## Next action',case['next_action'],'\n## Investigation timeline']
    lines += [f"- {to_pht(n['ts'])} | {n['author']} | {n['body']}" for n in notes]
    lines += ['\n## Indicators (defanged)'] + [f"- {i['type']}: {defang(i['value']) if i['type'] in ('URL','Domain','IPv4') else i['value']}" for i in indicators]
    lines += ['\n## Suggested validation / response (not executed)'] + ['- '+x for x in PLAYBOOKS[case['category']]]
    return '\n'.join(lines)+'\n'

def handover(cases):
    lines=['# SOC shift handover',f'Generated: {to_pht(now())}']
    for c in cases:
        if c['status']!='Closed': lines += ['',f"## {c['id']} | {c['priority']} | {c['title']}",f"Ticket: {c['ticket'] or 'Not assigned'} | Status: {c['status']} | Owner: {c['owner']}",f"Asset: {c['asset']}",f"Findings: {c['summary']}",f"Pending: {c['next_action'] or 'Not recorded'}",f"Last update: {to_pht(c['updated'])}"]
    return '\n'.join(lines)+'\n'

def safe_csv(rows):
    if not rows: return b''
    out=io.StringIO(); writer=csv.DictWriter(out,fieldnames=list(dict.fromkeys(k for row in rows for k in row))); writer.writeheader()
    for row in rows:
        sanitized={}
        for k,v in row.items():
            s=json.dumps(v,ensure_ascii=False) if isinstance(v,(list,dict)) else str(v if v is not None else '')
            sanitized[k]="'"+s if s.lstrip().startswith(('=','+','-','@')) or s.startswith(('\t','\r','\n')) else s
        writer.writerow(sanitized)
    return out.getvalue().encode('utf-8-sig')
