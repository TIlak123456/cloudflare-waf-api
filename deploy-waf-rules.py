#!/usr/bin/env python3
"""
Cloudflare WAF Rules Deployment Script
=======================================
Deploys 5 essential custom WAF rules via Cloudflare API

Usage:
    export CLOUDFLARE_API_TOKEN='your-token'
    export CLOUDFLARE_ZONE_ID='your-zone-id'
    python3 deploy-waf-rules.py

Or:
    python3 deploy-waf-rules.py --token YOUR_TOKEN --zone YOUR_ZONE_ID
"""

import os
import sys
import json
import argparse
import requests

# =============================================================================
# Configuration
# =============================================================================

def get_config():
    parser = argparse.ArgumentParser(description='Deploy Cloudflare WAF Rules')
    parser.add_argument('--token', default=os.getenv('CLOUDFLARE_API_TOKEN', ''), help='Cloudflare API Token')
    parser.add_argument('--zone', default=os.getenv('CLOUDFLARE_ZONE_ID', ''), help='Cloudflare Zone ID')
    parser.add_argument('--account', default=os.getenv('CLOUDFLARE_ACCOUNT_ID', ''), help='Cloudflare Account ID')
    parser.add_argument('--home-country', default=os.getenv('HOME_COUNTRY', 'US'), help='Home country code (default: US)')
    parser.add_argument('--allowed-countries', default=os.getenv('ALLOWED_COUNTRIES', 'US,CA,GB'), help='Comma-separated allowed countries (default: US,CA,GB)')
    parser.add_argument('--dry-run', action='store_true', help='Print rules without deploying')
    
    args = parser.parse_args()
    
    if not args.token:
        print("❌ Error: API token required. Set CLOUDFLARE_API_TOKEN or use --token")
        sys.exit(1)
    
    if not args.zone:
        print("❌ Error: Zone ID required. Set CLOUDFLARE_ZONE_ID or use --zone")
        sys.exit(1)
    
    return args

# =============================================================================
# WAF Rules Definition
# =============================================================================

def build_rules(home_country: str, allowed_countries: list) -> list:
    """Build the 5 WAF rules with configurable countries."""
    
    # Format allowed countries for expression: "US" "CA" "GB"
    countries_expr = ' '.join(f'"{c.strip()}"' for c in allowed_countries)
    
    return [
        {
            "expression": "(cf.client.bot)",
            "action": "skip",
            "action_parameters": {"ruleset": "current"},
            "description": "Rule 1: Allow Verified Good Bots - Skip WAF",
            "enabled": True
        },
        {
            "expression": f'(http.request.uri.path contains "/login" or http.request.uri.path contains "/admin" or http.request.uri.path contains "/wp-admin") and ip.geoip.country ne "{home_country}"',
            "action": "managed_challenge",
            "description": "Rule 2: Protect Admin Paths - Foreign Access Challenge",
            "enabled": True
        },
        {
            "expression": '(http.request.uri.path contains "../" or http.request.uri.path contains "/." or http.request.uri.path contains "..%2f") and not http.request.uri.path contains "/.well-known/"',
            "action": "block",
            "description": "Rule 3: Block Directory Traversal and Dotfile Access",
            "enabled": True
        },
        {
            "expression": '(http.user_agent eq "")',
            "action": "managed_challenge",
            "description": "Rule 4: Challenge Empty User-Agent Requests",
            "enabled": True
        },
        {
            "expression": f'(not ip.geoip.country in {{{countries_expr}}})',
            "action": "managed_challenge",
            "description": "Rule 5: Challenge Traffic from Non-Target Countries",
            "enabled": True
        }
    ]

# =============================================================================
# API Deployment
# =============================================================================

def deploy_ruleset(api_token: str, zone_id: str, rules: list) -> dict:
    """Deploy WAF ruleset via Cloudflare API."""
    
    url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/rulesets"
    
    headers = {
        "Authorization": f"Bearer {api_token}",
        "Content-Type": "application/json"
    }
    
    payload = {
        "name": "Custom WAF Security Rules",
        "description": "Production WAF rules: Bot management, geo-blocking, path protection",
        "kind": "zone",
        "phase": "http_request_firewall_custom",
        "rules": rules
    }
    
    response = requests.post(url, headers=headers, json=payload)
    return response.json()

def check_existing_ruleset(api_token: str, zone_id: str) -> str | None:
    """Check if a custom WAF ruleset already exists."""
    
    url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/rulesets"
    headers = {"Authorization": f"Bearer {api_token}"}
    
    response = requests.get(url, headers=headers)
    data = response.json()
    
    if data.get("success"):
        for ruleset in data.get("result", []):
            if ruleset.get("phase") == "http_request_firewall_custom":
                return ruleset.get("id")
    return None

def delete_ruleset(api_token: str, zone_id: str, ruleset_id: str) -> bool:
    """Delete existing ruleset."""
    
    url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/rulesets/{ruleset_id}"
    headers = {"Authorization": f"Bearer {api_token}"}
    
    response = requests.delete(url, headers=headers)
    # DELETE returns 204 No Content on success
    if response.status_code == 204:
        return True
    try:
        return response.json().get("success", False)
    except:
        return response.status_code in [200, 204]

# =============================================================================
# Main
# =============================================================================

def main():
    args = get_config()
    
    allowed_countries = [c.strip() for c in args.allowed_countries.split(',')]
    rules = build_rules(args.home_country, allowed_countries)
    
    print("🛡️  Cloudflare WAF Rules Deployment")
    print("=" * 50)
    print(f"   Zone ID: {args.zone}")
    print(f"   Home Country: {args.home_country}")
    print(f"   Allowed Countries: {', '.join(allowed_countries)}")
    print(f"   Rules to deploy: {len(rules)}")
    print()
    
    # Print rules summary
    for i, rule in enumerate(rules, 1):
        action = rule['action'].upper()
        print(f"   {i}. [{action:18}] {rule['description']}")
    print()
    
    if args.dry_run:
        print("📋 Dry run - Rules payload:")
        print(json.dumps(rules, indent=2))
        return
    
    # Check for existing ruleset
    existing_id = check_existing_ruleset(args.token, args.zone)
    if existing_id:
        print(f"⚠️  Existing ruleset found: {existing_id}")
        confirm = input("   Delete and replace? [y/N]: ").strip().lower()
        if confirm == 'y':
            if delete_ruleset(args.token, args.zone, existing_id):
                print("   ✓ Deleted existing ruleset")
            else:
                print("   ❌ Failed to delete existing ruleset")
                sys.exit(1)
        else:
            print("   Aborted.")
            sys.exit(0)
    
    # Deploy
    print("🚀 Deploying rules...")
    result = deploy_ruleset(args.token, args.zone, rules)
    
    if result.get("success"):
        ruleset_id = result["result"]["id"]
        print()
        print("✅ WAF rules deployed successfully!")
        print(f"   Ruleset ID: {ruleset_id}")
        print()
        print("📊 View in Dashboard:")
        print("   https://dash.cloudflare.com → Security → WAF → Custom Rules")
    else:
        print()
        print("❌ Deployment failed!")
        errors = result.get("errors", [])
        for error in errors:
            print(f"   Error {error.get('code')}: {error.get('message')}")
        sys.exit(1)

if __name__ == "__main__":
    main()
