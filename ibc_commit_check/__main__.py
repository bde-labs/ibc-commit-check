import argparse
import json
import sys
from pathlib import Path
from . import check_packet, parse, validate


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check synthetic IBC commitments offline', allow_abbrev=False)
    parser.add_argument('--json', action='store_true', dest='json_output')
    parser.add_argument('files', nargs='+')
    args = parser.parse_args(argv)
    try:
        documents = []
        for filename in args.files:
            try:
                documents.append(validate(parse(Path(filename).read_text(encoding='utf-8'))))
            except (OSError, ValueError, UnicodeError, RecursionError) as exc:
                raise ValueError(f'{filename}: {exc}') from exc
        findings = []
        for filename, doc in zip(args.files, documents):
            for packet in doc['packets']:
                findings.extend(check_packet(packet, filename))
    except (ValueError, UnicodeError, RecursionError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    summary = {'packets': sum(len(doc['packets']) for doc in documents), 'errors': sum(f['severity'] == 'error' for f in findings), 'warnings': sum(f['severity'] == 'warning' for f in findings), 'infos': sum(f['severity'] == 'info' for f in findings)}
    if args.json_output:
        print(json.dumps({'files': args.files, 'findings': findings, 'summary': summary}))
    else:
        for f in findings:
            print(f"{f['file']}:{f['packet_id']} {f['check_id']} {f['severity']}: {f['message']}")
    return int(summary['errors'] > 0)


if __name__ == '__main__':
    sys.exit(main())
