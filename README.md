# Cloudflare WAF API Deployment Scripts

Deploy 5 essential WAF custom rules to Cloudflare via API.

## Rules Deployed

| # | Rule | Action |
|---|------|--------|
| 1 | Allow Verified Good Bots | Skip |
| 2 | Protect Admin Paths (foreign access) | Managed Challenge |
| 3 | Block Directory Traversal & Dotfiles | Block |
| 4 | Challenge Empty User-Agent | Managed Challenge |
| 5 | Geoblock Non-Target Countries | Managed Challenge |

## Prerequisites

1. **Cloudflare API Token** with permissions:
   - Zone → Firewall Services → Edit
   - Create at: https://dash.cloudflare.com/profile/api-tokens

2. **Zone ID** - Found in Cloudflare Dashboard → Your Domain → Overview (right sidebar)

## Option 1: Bash Script

```bash
# Set credentials
export CLOUDFLARE_API_TOKEN='your-api-token'
export CLOUDFLARE_ZONE_ID='your-zone-id'

# Optional: customize countries
export HOME_COUNTRY='US'
export ALLOWED_COUNTRIES='"US" "CA" "GB"'

# Deploy
chmod +x deploy-waf-rules.sh
./deploy-waf-rules.sh
```

## Option 2: Python Script

```bash
# Install dependency
pip install requests

# Set credentials
export CLOUDFLARE_API_TOKEN='your-api-token'
export CLOUDFLARE_ZONE_ID='your-zone-id'

# Deploy
python3 deploy-waf-rules.py

# Or with arguments
python3 deploy-waf-rules.py --token YOUR_TOKEN --zone YOUR_ZONE_ID --home-country US --allowed-countries "US,CA,GB"

# Dry run (preview without deploying)
python3 deploy-waf-rules.py --dry-run
```

## Option 3: Direct cURL

```bash
curl -X POST "https://api.cloudflare.com/client/v4/zones/YOUR_ZONE_ID/rulesets" \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  --data @rules.json
```

## Customization

### Change Home Country
```bash
export HOME_COUNTRY='IN'  # India
```

### Change Allowed Countries
```bash
# Bash
export ALLOWED_COUNTRIES='"US" "CA" "GB" "AU" "DE"'

# Python
python3 deploy-waf-rules.py --allowed-countries "US,CA,GB,AU,DE"
```

### Add More Admin Paths
Edit the Rule 2 expression in the script to include additional paths:
```
/dashboard, /administrator, /wp-login.php, /cpanel
```

## Verify Deployment

After running the script:

1. Go to **Cloudflare Dashboard**
2. Navigate to **Security → WAF → Custom Rules**
3. Verify all 5 rules appear in correct order

## Troubleshooting

### "Authentication error"
- Verify API token has correct permissions
- Check token hasn't expired

### "Ruleset already exists"
- The Python script will prompt to delete and replace
- For bash, manually delete via Dashboard first

### "Invalid expression"
- `cf.client.bot` requires Pro plan or higher
- Check your Cloudflare plan supports the fields used
