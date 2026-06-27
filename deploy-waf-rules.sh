#!/bin/bash
# =============================================================================
# Cloudflare WAF Rules Deployment Script
# =============================================================================
# Deploys 5 essential custom WAF rules via Cloudflare API
# Usage: ./deploy-waf-rules.sh
# =============================================================================

set -e

# -----------------------------------------------------------------------------
# CONFIGURATION - Update these values
# -----------------------------------------------------------------------------
API_TOKEN="${CLOUDFLARE_API_TOKEN:-your-api-token-here}"
ZONE_ID="${CLOUDFLARE_ZONE_ID:-your-zone-id-here}"
ACCOUNT_ID="${CLOUDFLARE_ACCOUNT_ID:-your-account-id-here}"
HOME_COUNTRY="${HOME_COUNTRY:-US}"
ALLOWED_COUNTRIES="${ALLOWED_COUNTRIES:-\"US\" \"CA\" \"GB\"}"

# -----------------------------------------------------------------------------
# Validation
# -----------------------------------------------------------------------------
if [[ "$API_TOKEN" == "your-api-token-here" ]]; then
    echo "❌ Error: Set CLOUDFLARE_API_TOKEN environment variable"
    echo "   export CLOUDFLARE_API_TOKEN='your-token'"
    exit 1
fi

if [[ "$ZONE_ID" == "your-zone-id-here" ]]; then
    echo "❌ Error: Set CLOUDFLARE_ZONE_ID environment variable"
    echo "   export CLOUDFLARE_ZONE_ID='your-zone-id'"
    exit 1
fi

echo "🚀 Deploying WAF rules to Zone: $ZONE_ID"
echo "   Home Country: $HOME_COUNTRY"
echo "   Allowed Countries: $ALLOWED_COUNTRIES"
echo ""

# -----------------------------------------------------------------------------
# Deploy WAF Ruleset
# -----------------------------------------------------------------------------
RESPONSE=$(curl -s -X POST "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/rulesets" \
  -H "Authorization: Bearer ${API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "Custom WAF Security Rules",
    "description": "Production WAF rules: Bot management, geo-blocking, path protection",
    "kind": "zone",
    "phase": "http_request_firewall_custom",
    "rules": [
      {
        "expression": "(cf.client.bot)",
        "action": "skip",
        "action_parameters": {
          "ruleset": "current"
        },
        "description": "Rule 1: Allow Verified Good Bots - Skip WAF",
        "enabled": true
      },
      {
        "expression": "(http.request.uri.path contains \"/login\" or http.request.uri.path contains \"/admin\" or http.request.uri.path contains \"/wp-admin\") and ip.geoip.country ne \"'"${HOME_COUNTRY}"'\"",
        "action": "managed_challenge",
        "description": "Rule 2: Protect Admin Paths - Foreign Access Challenge",
        "enabled": true
      },
      {
        "expression": "(http.request.uri.path contains \"../\" or http.request.uri.path contains \"/.\" or http.request.uri.path contains \"..%2f\") and not http.request.uri.path contains \"/.well-known/\"",
        "action": "block",
        "description": "Rule 3: Block Directory Traversal and Dotfile Access",
        "enabled": true
      },
      {
        "expression": "(http.user_agent eq \"\")",
        "action": "managed_challenge",
        "description": "Rule 4: Challenge Empty User-Agent Requests",
        "enabled": true
      },
      {
        "expression": "(not ip.geoip.country in {'"${ALLOWED_COUNTRIES}"'})",
        "action": "managed_challenge",
        "description": "Rule 5: Challenge Traffic from Non-Target Countries",
        "enabled": true
      }
    ]
  }')

# -----------------------------------------------------------------------------
# Check Result
# -----------------------------------------------------------------------------
SUCCESS=$(echo "$RESPONSE" | grep -o '"success":[^,]*' | cut -d':' -f2)

if [[ "$SUCCESS" == "true" ]]; then
    RULESET_ID=$(echo "$RESPONSE" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)
    echo "✅ WAF rules deployed successfully!"
    echo "   Ruleset ID: $RULESET_ID"
    echo ""
    echo "📊 View in Dashboard:"
    echo "   https://dash.cloudflare.com/?to=/:account/:zone/security/waf/custom-rules"
else
    echo "❌ Deployment failed!"
    echo "$RESPONSE" | python3 -m json.tool 2>/dev/null || echo "$RESPONSE"
    exit 1
fi
