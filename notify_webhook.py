#!/usr/bin/env python3
"""Post a Litmiq scan summary to Slack or Discord incoming webhooks.

Reads litmiq-report.json. Webhook URLs come from the environment:
  LITMIQ_SLACK_WEBHOOK, LITMIQ_DISCORD_WEBHOOK
  LITMIQ_NOTIFY_ON = failure (default) | always
Only https://hooks.slack.com/ and https://discord.com/api/webhooks/ (or discordapp.com) URLs are used.
Webhook URLs are never printed. A failed notification never fails the build.
"""
import json, os, sys, urllib.error, urllib.parse, urllib.request

SLACK_HOSTS = {"hooks.slack.com", "hooks.slack-gov.com"}
DISCORD_HOSTS = {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}


def allowed(url, hosts, path_prefix):
    try:
        u = urllib.parse.urlparse(url)
    except Exception:
        return False
    return u.scheme == "https" and (u.hostname or "").lower() in hosts and u.path.startswith(path_prefix)


def post(url, payload, label):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "Litmiq-Scanner/1.1"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            print(f"Litmiq {label} notification sent ({r.status}).")
    except urllib.error.HTTPError as e:
        print(f"::warning::Litmiq {label} notification failed (HTTP {e.code}).")
    except Exception as e:
        print(f"::warning::Litmiq {label} notification failed ({type(e).__name__}).")


def main():
    slack = os.environ.get("LITMIQ_SLACK_WEBHOOK", "").strip()
    discord = os.environ.get("LITMIQ_DISCORD_WEBHOOK", "").strip()
    if not slack and not discord:
        return 0
    try:
        card = json.load(open(os.environ.get("LITMIQ_REPORT", "litmiq-report.json")))
    except Exception:
        print("::warning::Litmiq notification skipped: litmiq-report.json not found.")
        return 0
    threshold = int(os.environ.get("LITMIQ_THRESHOLD", "70") or 70)
    fail_crit = os.environ.get("LITMIQ_FAIL_CRIT", "true") == "true"
    sc = card.get("severity_counts", {})
    failed = card.get("score", 0) < threshold or (fail_crit and sc.get("critical", 0) > 0)
    if os.environ.get("LITMIQ_NOTIFY_ON", "failure").lower() != "always" and not failed:
        print("Litmiq notification skipped: scan passed (notify-on is failure).")
        return 0
    repo = os.environ.get("GITHUB_REPOSITORY") or card.get("repo") or "repository"
    sha = (os.environ.get("GITHUB_SHA") or "")[:7]
    run = ""
    if os.environ.get("GITHUB_SERVER_URL") and os.environ.get("GITHUB_RUN_ID"):
        run = f"{os.environ['GITHUB_SERVER_URL']}/{repo}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    status = "FAIL" if failed else "PASS"
    summary = (f"Litmiq security scan {status}: {repo}{' @ ' + sha if sha else ''} scored "
               f"{card.get('score')}/100 (grade {card.get('grade')}, threshold {threshold}). "
               f"Critical {sc.get('critical', 0)}, high {sc.get('high', 0)}, medium {sc.get('medium', 0)}, low {sc.get('low', 0)}.")
    note = "Static review signals, not proof of exploitability."
    if slack:
        if allowed(slack, SLACK_HOSTS, "/"):
            text = summary + (f" <{run}|View run>" if run else "") + f"\n_{note}_"
            post(slack, {"text": text}, "Slack")
        else:
            print("::warning::Litmiq Slack notification skipped: slack-webhook must be an https://hooks.slack.com/ URL.")
    if discord:
        if allowed(discord, DISCORD_HOSTS, "/api/webhooks/"):
            content = summary + (f" {run}" if run else "") + f"\n{note}"
            post(discord, {"content": content[:1900], "allowed_mentions": {"parse": []}}, "Discord")
        else:
            print("::warning::Litmiq Discord notification skipped: discord-webhook must be an https://discord.com/api/webhooks/ URL.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
