"""P4 entry point. Load the published P3 adapter and the pinned protocol."""
import argparse
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--p3', type=Path, required=True)
    parser.add_argument('role', choices=['gateway', 'registry', 'holder'])
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--gateway', default='192.0.2.20:19443')
    parser.add_argument('--registry', default='127.0.0.1:19444')
    parser.add_argument('--hard-holders', type=int, default=0)
    args = parser.parse_args()
    sys.path.insert(0, str(args.p3.resolve()))
    from phase3 import source
    root = source(args.source)
    from phase3_net.transport import read_json, serve, tls_context
    if args.role == 'holder':
        from exposure_holder import run
        run(args.lab, args.gateway)
        return
    from exposure_services import EventLog, ExposureGateway, OnlineRegistry
    tls = args.lab / 'tls'
    if args.role == 'registry':
        formal = read_json(root / 'configs/paper.json')
        issuer = OnlineRegistry(args.lab, args.hard_holders, formal, EventLog(args.lab / 'rm.jsonl'))
        serve(args.registry, tls_context(tls, 'registry', server=True), issuer.dispatch)
    else:
        gateway = ExposureGateway(args.lab, args.registry, tls_context(tls, 'gateway'),
                                  EventLog(args.lab / 'gw.jsonl'))
        serve(args.gateway, tls_context(tls, 'gateway', server=True), gateway.dispatch)


if __name__ == '__main__':
    main()

