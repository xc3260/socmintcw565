from utils.indicators import extract_case_indicators

def calculate_case_risk(case):
    """
    Evaluates a Case instance and calculates a structured risk score from 0 to 100
    based on multiple forensic parameters. Returns a tuple: (score, breakdown_list)
    """
    score = 0
    breakdown = []
    
    # 1. Base Priority Level Points
    priority_points = {
        "Critical": 30,
        "High": 20,
        "Medium": 10,
        "Low": 5
    }
    base_pts = priority_points.get(case.priority, 10)
    score += base_pts
    breakdown.append(f"Priority Level is designated '{case.priority}' (+{base_pts} pts)")
    
    # 2. Linked Alerts Severity Ingestion
    critical_alerts = 0
    high_alerts = 0
    other_alerts = 0
    for alert in case.alerts:
        if alert.status != "Closed":
            if alert.severity == "Critical":
                critical_alerts += 1
            elif alert.severity == "High":
                high_alerts += 1
            else:
                other_alerts += 1
                
    if critical_alerts > 0:
        alert_pts = min(35, critical_alerts * 20)
        score += alert_pts
        breakdown.append(f"{critical_alerts} Active Critical Alerts attached (+{alert_pts} pts)")
    if high_alerts > 0:
        alert_pts = min(25, high_alerts * 12)
        score += alert_pts
        breakdown.append(f"{high_alerts} Active High Severity Threat alerts detected (+{alert_pts} pts)")
    if other_alerts > 0:
        alert_pts = min(15, other_alerts * 5)
        score += alert_pts
        breakdown.append(f"{other_alerts} Medium/Low severity alerts connected (+{alert_pts} pts)")
        
    # 3. Indicators Footprint Analysis
    indicators = extract_case_indicators(case)
    
    # Count cryptocurrency addresses specifically
    wallets = [i for i in indicators if "Crypto Wallet" in i["type"]]
    if wallets:
        wallet_pts = min(20, len(wallets) * 10)
        score += wallet_pts
        breakdown.append(f"High risk cryptocurrency wallet footprint detected ({len(wallets)} address(es) matched) (+{wallet_pts} pts)")
        
    # Indicators volume
    ind_count = len(indicators)
    if ind_count > 0:
        volume_pts = min(20, ind_count * 3)
        score += volume_pts
        breakdown.append(f"Intel network indicator volume ({ind_count} unique items parsed) (+{volume_pts} pts)")
        
    # Categories complexity
    unique_types = set(i["type"] for i in indicators)
    if len(unique_types) >= 3:
        complexity_pts = 10
        score += complexity_pts
        breakdown.append(f"Highly complex threat pattern ({len(unique_types)} distinct IOC channels) (+{complexity_pts} pts)")
        
    # Active investigations overlap (simulate cross-referencing risk)
    # We will cap the final score at 100
    final_score = min(100, score)
    
    return final_score, breakdown
