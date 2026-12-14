#!/usr/bin/env bash
# Run only on a disposable Ubuntu runner with Fail2ban and systemd.
set -euo pipefail

if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ]]; then
    echo 'This test requires a disposable GitHub-hosted runner.' >&2
    exit 1
fi

run_security() {
    sudo env PYTHONPATH=src python3 - "$1" <<'PY'
import sys
from selfsni import provision

state = {'xui_version': 'v3.12.0', 'ssh_ports': [22], 'security_steps': ['fail2ban']}
if sys.argv[1] == 'setup':
    provision.security(state)
else:
    provision.repair_fail2ban_checkpoint(state)
PY
}

files=(
    /etc/fail2ban/jail.d/3x-ipl.conf
    /etc/fail2ban/filter.d/3x-ipl.conf
    /etc/fail2ban/action.d/3x-ipl.conf
)
preference=/etc/default/x-ui
[[ ! -e $preference && ! -e ${files[0]} ]]
base_jail=/etc/fail2ban/jail.local
operator_jail=/etc/fail2ban/jail.d/99-operator.local
[[ ! -e $base_jail && ! -e $operator_jail ]]
printf '[sshd]\nenabled = false\n[recidive]\nenabled = true\n' | sudo tee "$base_jail" >/dev/null
printf '[operator]\nenabled = false\nfilter = sshd\n' | sudo tee "$operator_jail" >/dev/null
sudo systemctl start fail2ban
sudo fail2ban-client ping
sudo fail2ban-client reload --if-exists sshd
sudo fail2ban-client reload --if-exists recidive
sudo fail2ban-client status recidive
pid=$(systemctl show -p MainPID --value fail2ban)
config=$(sudo sha256sum "$base_jail" "$operator_jail")

check_jails() {
    sudo fail2ban-client status sshd
    sudo fail2ban-client status 3x-ipl
    sudo fail2ban-client status recidive
    sudo grep -qx 'XUI_ENABLE_FAIL2BAN=true' "$preference"
    [[ $(systemctl show -p MainPID --value fail2ban) == "$pid" ]]
    [[ $(sudo sha256sum "$base_jail" "$operator_jail") == "$config" ]]
}

firewall_rules() {
    # Timestamps and packet counters change without a policy change.
    sudo iptables-save | sed -E '/^#/d; s/ \[[0-9]+:[0-9]+\]$//'
}

echo 'Clean SECURITY with no saved 3x-ui choice'
if sudo fail2ban-client status sshd; then
    echo 'The clean SECURITY fixture must start without sshd' >&2
    exit 1
fi
run_security setup
check_jails
initial=$(sudo sha256sum "${files[@]}" "$preference" /etc/fail2ban/jail.d/selfsni-ssh.local)
rules=$(firewall_rules)
run_security setup
run_security repair
check_jails
[[ $(sudo sha256sum "${files[@]}" "$preference" /etc/fail2ban/jail.d/selfsni-ssh.local) == "$initial" ]]
diff -u <(printf '%s\n' "$rules") <(firewall_rules)

echo 'Late resume with the v0.4.6 opt-out and an existing sshd jail'
sudo fail2ban-client stop 3x-ipl
sudo rm -- "${files[@]}"
# v0.4.6 persisted the opt-out during panel bootstrap and never overrode it.
sudo rm -f -- "$preference"
sudo env XUI_ENABLE_FAIL2BAN=false bash vendor/3x-ui/x-ui.sh setup-fail2ban install
sudo env XUI_ENABLE_FAIL2BAN=true bash vendor/3x-ui/x-ui.sh setup-fail2ban
sudo grep -qx 'XUI_ENABLE_FAIL2BAN=false' "$preference"
if sudo fail2ban-client status 3x-ipl; then
    echo 'Persistent opt-out failed to suppress upstream setup' >&2
    exit 1
fi
run_security repair
check_jails

echo 'Repair an interrupted generation of the upstream files'
sudo fail2ban-client stop 3x-ipl
sudo rm -- "${files[1]}"
run_security repair
check_jails
[[ $(sudo sha256sum "${files[@]}" "$preference" /etc/fail2ban/jail.d/selfsni-ssh.local) == "$initial" ]]
diff -u <(printf '%s\n' "$rules") <(firewall_rules)
