import re

def extract_indicators(text):
    """
    Parses a string text block and returns a list of unique dictionaries,
    each representing an extracted indicator of compromise (IOC) or threat entity.
    """
    if not text:
        return []
    
    indicators = []
    seen = set()
    
    # 1. Emails
    emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text)
    for e in set(emails):
        val = e.strip().lower()
        if val not in seen:
            seen.add(val)
            indicators.append({"type": "Email", "value": val})
            
    # 2. UPI IDs (usually custom suffix, handle overlapping emails)
    # Target common suffixes or standard UPI strings
    upis = re.findall(r'\b[a-zA-Z0-9.\-_]+@[a-zA-Z]{3,}\b', text)
    for u in set(upis):
        val = u.strip().lower()
        if val not in seen:
            seen.add(val)
            indicators.append({"type": "UPI ID", "value": val})
            
    # 3. Crypto Wallet (BTC)
    btc = re.findall(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b', text)
    for b in set(btc):
        val = b.strip()
        if val not in seen:
            seen.add(val)
            indicators.append({"type": "Crypto Wallet (BTC)", "value": val})
            
    # 4. Crypto Wallet (ETH)
    eth = re.findall(r'\b0x[a-fA-F0-9]{40}\b', text)
    for et in set(eth):
        val = et.strip()
        if val not in seen:
            seen.add(val)
            indicators.append({"type": "Crypto Wallet (ETH)", "value": val})
            
    # 5. Phone Numbers (Support formats like +91..., 000-000-0000, etc.)
    # Simple digits regex with optional leading + and separators
    phones = re.findall(r'\+?[0-9]{1,3}[-.\s]?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}', text)
    for p in set(phones):
        val = p.strip()
        # Ensure it has enough digits to be a phone number
        digits = re.sub(r'\D', '', val)
        if len(digits) >= 10 and val not in seen:
            seen.add(val)
            indicators.append({"type": "Phone Number", "value": val})
            
    # 6. URLs
    urls = re.findall(r'https?://[^\s/$.?#].[^\s]*', text)
    for url in set(urls):
        val = url.strip()
        # Clean trailing punctuation
        val = re.sub(r'[.,;!?]$', '', val)
        if val not in seen:
            seen.add(val)
            indicators.append({"type": "URL", "value": val})
            
    # 7. Domains
    domains = re.findall(r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b', text)
    for d in set(domains):
        val = d.strip().lower()
        # Exclude email domains and common system extensions
        if val not in seen:
            is_email_domain = any(val in e for e in seen if "@" in e)
            is_system_ext = val.endswith(('.py', '.db', '.html', '.css', '.js', '.png', '.jpg', '.gif', '.cfg', '.txt', '.md', '.log', '.webp'))
            if not is_email_domain and not is_system_ext:
                seen.add(val)
                indicators.append({"type": "Domain", "value": val})
                
    # 8. Social Handles
    handles = re.findall(r'(?:^|\s)(@[a-zA-Z0-9_]{3,30})\b', text)
    for h in set(handles):
        val = h.strip()
        if val not in seen:
            seen.add(val)
            indicators.append({"type": "Social Handle", "value": val})
            
    # 9. Hashtags
    hashtags = re.findall(r'(?:^|\s)(#[a-zA-Z0-9_]{2,30})\b', text)
    for ht in set(hashtags):
        val = ht.strip()
        if val not in seen:
            seen.add(val)
            indicators.append({"type": "Hashtag", "value": val})
            
    return indicators

def extract_case_indicators(case):
    """
    Scans all text metadata, notes, and alerts inside a case to compile a master list
    of unique extracted indicators.
    """
    text_blocks = []
    if case.case_title:
        text_blocks.append(case.case_title)
    if case.description:
        text_blocks.append(case.description)
    
    for note in case.notes.all():
        if note.note_text:
            text_blocks.append(note.note_text)
            
    for item in case.evidence:
        if item.title:
            text_blocks.append(item.title)
        if item.description:
            text_blocks.append(item.description)
        if item.associated_entity:
            text_blocks.append(item.associated_entity)
        if item.annotation:
            text_blocks.append(item.annotation)
            
    for alert in case.alerts:
        if alert.username:
            text_blocks.append(alert.username)
        if alert.raw_message:
            text_blocks.append(alert.raw_message)
            
    full_text = "\n".join(text_blocks)
    return extract_indicators(full_text)
