#!/usr/bin/env bash
# collect-azure-snapshot.sh - Build a read-only Azure posture snapshot via `az`.
#
# Runs only read/list `az` commands and assembles the JSON snapshot consumed by
# Invoke-AzurePostureScan.ps1. Requires the Azure CLI + an authenticated session
# (`az login`) with at least Reader on the target subscription.
#
# NOTE: this talks to a live subscription, so CI validates its SYNTAX (bash -n)
# but cannot execute it. Review before running. bash 3.2+ / jq required.
#
# Author : Anthony Harwelik <aharwelik@gmail.com>  https://github.com/aharwelik
# License: MIT
set -euo pipefail

OUT="azure-snapshot.json"
SUB=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o|--out) OUT="${2:-}"; shift 2;;
    -s|--subscription) SUB="${2:-}"; shift 2;;
    -h|--help) echo "usage: collect-azure-snapshot.sh [-s <subId>] [-o out.json]"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done
command -v az >/dev/null 2>&1 || { echo "Azure CLI (az) not found" >&2; exit 2; }
command -v jq >/dev/null 2>&1 || { echo "jq not found" >&2; exit 2; }
[ -n "$SUB" ] && az account set --subscription "$SUB"
SUBNAME="$(az account show --query 'name' -o tsv 2>/dev/null || echo unknown)"
SUBID="$(az account show --query 'id' -o tsv 2>/dev/null || echo unknown)"

# Each metric is a read-only query; failures degrade to a safe default.
q() { az "$@" 2>/dev/null || echo ""; }

pub_blob=$(az storage account list --query "[?allowBlobPublicAccess==\`true\`] | length(@)" -o tsv 2>/dev/null || echo 0)
sec_xfer_bad=$(az storage account list --query "[?enableHttpsTrafficOnly==\`false\`] | length(@)" -o tsv 2>/dev/null || echo 0)
nsg_open=$(az network nsg list --query "[?securityRules[?access=='Allow' && direction=='Inbound' && (destinationPortRange=='22' || destinationPortRange=='3389') && (sourceAddressPrefix=='*' || sourceAddressPrefix=='0.0.0.0/0')]] | length(@)" -o tsv 2>/dev/null || echo 0)

jq -n \
  --arg subname "$SUBNAME" --arg subid "$SUBID" --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --argjson pubblob "${pub_blob:-0}" --argjson secxfer "${sec_xfer_bad:-0}" --argjson nsgopen "${nsg_open:-0}" \
  '{
    _meta: { subscription: ($subname + " (" + $subid + ")"), collectedUtc: $ts, tool: "collect-azure-snapshot" },
    identity:  { privilegedMfaEnforced: null, conditionalAccessEnabled: null, guestOwnerCount: null },
    defender:  { standardTierEnabled: null, autoProvisioningOn: null },
    storage:   { publicBlobAccountCount: $pubblob, secureTransferAllEnabled: ($secxfer == 0) },
    sql:       { minTls12: null, auditingEnabled: null },
    logging:   { activityLogRetentionDays: null, diagnosticsToLogAnalytics: null },
    network:   { nsgOpenMgmtPortsCount: $nsgopen, networkWatcherAllRegions: null },
    keyvault:  { purgeProtectionAll: null, keysWithoutExpiryCount: null }
  }' > "$OUT"

echo "wrote snapshot -> $OUT"
echo "NOTE: fields left null require Graph/Defender/SQL reads; extend q() blocks for full coverage." >&2
