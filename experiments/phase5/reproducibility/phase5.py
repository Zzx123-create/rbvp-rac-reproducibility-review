"""P5 reuses the original P3 verifier/PEP and P4 online Registry."""
import argparse
import sys
import threading
from pathlib import Path


def main():
    cli = argparse.ArgumentParser()
    for option in ('source','p3','p4','lab'):
        cli.add_argument('--'+option,required=True,type=Path)
    cli.add_argument('--gateway',default='192.0.2.20:19443')
    cli.add_argument('--registry',default='127.0.0.1:19444')
    cli.add_argument('--issued',type=int,default=1)
    cli.add_argument('role',choices=('gateway','registry','holder'))
    a = cli.parse_args()
    sys.path[:0] = [str(a.p3.resolve()),str(a.p4.resolve())]
    from phase3 import source
    root = source(a.source)
    from phase3_net.transport import read_json, serve, tls_context, require_role
    tls = a.lab/'tls'
    if a.role=='holder':
        from reauth_holder import run
        run(a.lab,a.gateway)
        return
    from exposure_services import EventLog, ExposureGateway, OnlineRegistry, clock
    if a.role=='registry':
        rm = OnlineRegistry(a.lab,a.issued-1,read_json(root/'configs/paper.json'),EventLog(a.lab/'rm.jsonl'))
        serve(a.registry,tls_context(tls,'registry',True),rm.dispatch)
        return

    class Gateway(ExposureGateway):
        def __init__(self):
            self.request_context = threading.local()
            super().__init__(a.lab,a.registry,tls_context(tls,'gateway'),EventLog(a.lab/'gateway.jsonl'))

        def authenticate(self,data,pdp):
            self.request_context.auth_start = clock()
            return super().authenticate(data,pdp)

        def dispatch(self,path,peer,data,peer_ip):
            inbound = clock()
            if path=='/p5-state':
                require_role(peer,'operator')
                with self.lock:
                    return {'registry_event':self.feed.event, 'registry_versions':self.env.registry_versions,
                            'stamp':clock()}
            tags = (data or {}).get('p5_trace')
            if not tags:
                return super().dispatch(path,peer,data,peer_ip)
            require_role(peer,'holder')
            self.request_context.auth_start = None
            result = None
            error = None
            try:
                result = super().dispatch(path,peer,data,peer_ip)
                return result
            except Exception as exc:
                error = str(exc)
                raise
            finally:
                done = clock()
                auth_start = self.request_context.auth_start
                reply = result or {}
                token = (reply.get('rac') or {}).get('body') or {}
                self.event_log.write('gateway_rpc',done,path=path,trace=tags,inbound_mono_ns=inbound['mono_ns'],
                    init_auth_gate_mono_ns=auth_start['mono_ns'] if auth_start else None,
                    auth_gate_queue_ms=(auth_start['mono_ns']-inbound['mono_ns'])/1e6 if auth_start else None,
                    reason=reply.get('reason',error),effect=reply.get('effect'),read=reply.get('reading') is not None,
                    registry_event=reply.get('registry_event'), issued_at_utc_s=token.get('issued_at'),
                    expires_at_utc_s=token.get('expires_at'), rac_registry_versions=token.get('registry_dependencies'),
                    auth_verifications=reply.get('rbvp_verifications',0),
                    verifier_ms=reply.get('server_rbvp_verify_ms'))
    serve(a.gateway,tls_context(tls,'gateway',True),Gateway().dispatch)


if __name__=='__main__':
    main()
