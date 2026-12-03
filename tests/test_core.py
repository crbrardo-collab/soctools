import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
from core import *
from forensics import normalize
from intel import Intel

class CoreTests(unittest.TestCase):
    def test_iocs(self):
        self.assertEqual(classify('hxxps://bad[.]example/x')['value'],'https://bad.example/x')
        self.assertIsNone(classify('999.999.1.1'))
        self.assertIn('inferred',classify('bad.example/path')['scope'])
        self.assertIsNone(classify('http://a:b@example.com'))
        self.assertEqual(classify('2001:db8::1')['type'],'IPv6')
        self.assertEqual(classify('192.168.1.1')['scope'],'Non-global IP')
        self.assertEqual(len(extract('8.8.8.8\n8[.]8[.]8[.]8\nfoo.example')),2)
    def test_csv(self):
        data=b'ID,link\n001,old.example\n002,hxxps://a[.]example\n003,hxxps://a[.]example\n'
        rows,count=extract_csv(data,'ID','link','001'); self.assertEqual(count,2); self.assertEqual(rows[0]['source_ids'],['002','003'])
        with self.assertRaises(ValueError): extract_csv(data,'ID','link','123')
        self.assertIn("'=CMD",safe_csv([{'a':'=CMD'}]).decode('utf-8-sig'))
    def test_time_hash_priority(self):
        self.assertEqual(to_pht('2026-12-03T00:00:00Z'),'2026-12-03 08:00:00 PHT')
        self.assertEqual(to_pht('2026-12-03T08:00:00+08:00'),'2026-12-03 08:00:00 PHT')
        self.assertEqual(hashes(b'abc')['SHA256'],'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        self.assertEqual(recommend_priority(IMPACTS[0]),'Needs assessment')
    def test_case_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Store(Path(tmp)/'test.db'); cid=db.create('Test alert',CATEGORIES[0],PRIORITIES[1],'Analyst','HOST','Findings','Validate','INC1','Suspected major compromise')
            db.update(cid,'Investigating',PRIORITIES[1],'Analyst','Review','Lead','Assigned')
            self.assertEqual(db.attach(cid,extract('evil.example\nevil.example')),1)
            self.assertEqual(db.attach(cid,extract('evil.example')),0)
            c,n,i=db.get(cid); self.assertEqual(len(n),2); self.assertIn('evil[.]example',case_report(c,n,i)); self.assertIn(cid,handover(db.list()))
            db.update(cid,'Closed',PRIORITIES[1],'Analyst','None','Lead','Verified'); self.assertNotIn(cid,handover(db.list()))
    def test_provider_mapping(self):
        rec={'Event':{'System':{'EventID':1,'Provider':{'#attributes':{'Name':'Other'}}}}}
        self.assertEqual(normalize(rec)['description'],'Unmapped event')
        rec['Event']['System']['Provider']['#attributes']['Name']='Microsoft-Windows-Sysmon'
        self.assertEqual(normalize(rec)['description'],'Process creation')
    @patch('intel.requests.get')
    def test_reputation_unknown(self,get):
        get.return_value=Mock(status_code=404); e=Intel(); self.assertEqual(e.lookup('example.com',vt='dummy')['VirusTotal'],{'status':'Not found'})
        get.reset_mock(); e.lookup('127.0.0.1',vt='dummy'); get.assert_not_called()
if __name__=='__main__': unittest.main()
