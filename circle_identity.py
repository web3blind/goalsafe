"""Read-only Circle-owned mainnet registry, never executed as code.

Canonical Circle HTML/Markdown currently fail the unchanged HTTP age budget.
This separately reviewed issuer source is the Base entry in Circle's cctp-go
mainnet registry, obtained through GitHub's exact Contents API path/ref.
HTTP Date/Age/elapsed and expiry remain PublicTransport's responsibility.
No semantic-search/AI result, ticker, supplied RPC URL or old cache is trusted.
"""
import base64
import binascii
import re

URL = 'https://api.github.com/repos/circlefin/cctp-go/contents/chains.go?ref=main'
HTML_URL = 'https://github.com/circlefin/cctp-go/blob/main/chains.go'


def verify(data, expected):
    """Fail closed on ambiguous envelope, function, fields or mainnet identity."""
    reason = 'USDC_CONTRACT_IDENTITY_UNVERIFIED'
    if not isinstance(data, dict) or any(data.get(k) != v for k, v in {
        'type': 'file', 'name': 'chains.go', 'path': 'chains.go',
        'encoding': 'base64', 'html_url': HTML_URL,
        'url': URL,
    }.items()):
        raise ValueError(reason)
    if not isinstance(data.get('content'), str) or type(data.get('size')) is not int:
        raise ValueError(reason)
    try:
        raw = base64.b64decode(data['content'].replace('\n', ''), validate=True)
        text = raw.decode('utf-8')
    except (ValueError, UnicodeError, binascii.Error) as error:
        raise ValueError(reason) from error
    if (len(raw) != data['size'] or not 0 < len(raw) <= 100_000
            or '/*' in text or '`' in text):
        raise ValueError(reason)
    # The reviewed source is a flat literal slice; do not interpret arbitrary Go.
    functions = re.findall(
        r'^func GetMainnetChains\(\) \[\]Chain \{\n(.*?)^\}',
        text, flags=re.MULTILINE | re.DOTALL,
    )
    if len(functions) != 1:
        raise ValueError(reason)
    body = '\n'.join(line for line in functions[0].splitlines()
                     if not line.lstrip().startswith('//'))
    if '/*' in body or '`' in body:
        raise ValueError(reason)
    literal = re.fullmatch(
        r'\s*const\s*\(\s*tokenMessengerV2Addr\s*=\s*"0x[0-9a-fA-F]{40}"'
        r'\s*messageTransmitterV2Addr\s*=\s*"0x[0-9a-fA-F]{40}"\s*\)'
        r'\s*return \[\]Chain\{(.*)\}\s*', body, flags=re.DOTALL,
    )
    if literal is None:
        raise ValueError(reason)
    block_pattern = r'^\s*\{\s*\n(.*?)^\s*\},\s*$'
    blocks = re.findall(block_pattern, literal[1], flags=re.MULTILINE | re.DOTALL)
    if re.sub(block_pattern, '', literal[1], flags=re.MULTILINE | re.DOTALL).strip():
        raise ValueError(reason)
    candidates = []
    for block in blocks:
        fields = {}
        for line in block.splitlines():
            if not line.strip() or line.lstrip().startswith('//'):
                continue
            match = re.fullmatch(r'\s*(\w+):\s*(.*?),\s*(?://.*)?', line)
            if match is None or match[1] in fields:
                raise ValueError(reason)
            fields[match[1]] = match[2].strip()
        if (not re.fullmatch(r'"[A-Za-z0-9 ]+"', fields.get('Name', ''))
                or not re.fullmatch(r'big\.NewInt\([0-9]+\)', fields.get('ChainID', ''))):
            raise ValueError(reason)
        if fields.get('Name') == '"Base"' or fields.get('ChainID') == 'big.NewInt(8453)':
            candidates.append(fields)
    if len(candidates) != 1:
        raise ValueError(reason)
    item = candidates[0]
    if (item.get('Name') != '"Base"' or item.get('ChainID') != 'big.NewInt(8453)'
            or item.get('IsTestnet') != 'false' or item.get('Domain') != '6'
            or item.get('USDC', '').lower() != '"' + expected.lower() + '"'):
        raise ValueError(reason)
    return {'source_url': URL, 'registry_path': 'GetMainnetChains/Base',
            'chain_id': 8453, 'is_testnet': False}
