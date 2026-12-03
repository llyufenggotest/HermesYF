import socket
import unittest
from unittest.mock import patch
from yf_tools.assessment_plan import ScopeViolation

class DestinationDenyTests(unittest.TestCase):
    def test_resolver_denies_literal_and_pinned_cidr(self):
        from yf_tools.pinned_http import resolve
        policy={'egress':'http://127.0.0.1:7890','_contract_forbidden':['203.0.113.0/24'],
                'dns_addresses':{'example.test':['203.0.113.5']},'allow_private_dns':True}
        for host in ['203.0.113.5','example.test']:
            with self.subTest(host=host),self.assertRaises(ScopeViolation):resolve(policy,host,80)
    def test_socket_connect_rechecks_numeric_destination(self):
        from yf_tools.egress import connect_tcp
        p={'egress':'http://127.0.0.1:7890','_contract_forbidden':['203.0.113.0/24']}
        d=(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,('203.0.113.5',80))
        with patch('yf_tools.egress.socket.socket') as action:
            with self.assertRaises(ScopeViolation):connect_tcp(p,d)
            action.assert_not_called()

if __name__=='__main__':unittest.main()
