import http.server
import json
from pathlib import Path
import select
import socket
import socketserver
import tempfile
import threading
import unittest


class ConnectProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    def __init__(self,*args,**kwargs):
        self.requests=[]
        super().__init__(*args,**kwargs)


class TargetServer(http.server.ThreadingHTTPServer):
    def __init__(self,*args,**kwargs):
        self.requests=[]
        super().__init__(*args,**kwargs)


class Tunnel(socketserver.BaseRequestHandler):
    def handle(self):
        header=bytearray()
        while not header.endswith(b'\r\n\r\n'):
            chunk=self.request.recv(1)
            if not chunk:return
            header.extend(chunk)
            if len(header)>16384:return
        method,authority,_=bytes(header).split(b'\r\n',1)[0].decode().split()
        if method!='CONNECT':return
        host,port=authority.rsplit(':',1)
        self.server.requests.append(authority)
        try:upstream=socket.create_connection((host.strip('[]'),int(port)),timeout=3)
        except OSError:
            self.request.sendall(b'HTTP/1.1 502 Bad Gateway\r\n\r\n');return
        self.request.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        with upstream:
            peers=[self.request,upstream]
            while True:
                ready,_,_=select.select(peers,[],[],3)
                if not ready:return
                for source in ready:
                    data=source.recv(8192)
                    if not data:return
                    (upstream if source is self.request else self.request).sendall(data)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.server.requests.append(('HEAD',self.path))
        self.send_response(200);self.end_headers()
    def do_GET(self):
        self.server.requests.append(('GET',self.path))
        body=b'WORKFLOW-LOCAL-CONTROL'
        self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def log_message(self,format,*args):pass


class WorkflowRealTests(unittest.TestCase):
    def test_real_proxy_target_report_contract_and_no_repeat_resume(self):
        from yf_tools.workflow import assess
        from yf_tools import task_contract as tc
        target=TargetServer(('127.0.0.1',0),Handler)
        proxy=ConnectProxy(('127.0.0.1',0),Tunnel)
        for server in (target,proxy):threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as d:
                url=f'http://127.0.0.1:{target.server_port}/'
                result=assess(url,d,proxy=f'http://127.0.0.1:{proxy.server_address[1]}',duration=30)
                self.assertEqual(result['state'],'delivered',result)
                report=json.loads(Path(result['report_path']).read_text())
                self.assertTrue(report['assessment']['coverage_complete'])
                self.assertEqual(report['assessment']['task_counts'],{'http_baseline':1,'port_scan':1,'template_scan':1})
                templates=next(x for x in report['assessment']['results'] if x['task_type']=='template_scan')
                self.assertEqual(templates['match_count'],0)
                self.assertEqual(templates['request_count'],2)
                self.assertFalse(templates['vulnerability_verified'])
                self.assertGreaterEqual(len(proxy.requests),4)
                self.assertEqual(tc.verify(tc.load(Path(d)/'contract.json')),[])
                count=len(proxy.requests)
                resumed=assess(url,d,resume=True)
                self.assertEqual(resumed['state'],'delivered')
                self.assertEqual(len(proxy.requests),count)
        finally:
            for server in (target,proxy):server.shutdown();server.server_close()

if __name__=='__main__':unittest.main()
