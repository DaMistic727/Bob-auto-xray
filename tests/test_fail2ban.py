from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from selfsni import provision
from selfsni.core import CommandError, InstallError, save


class SecurityTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for context in (patch.object(provision, 'SYSTEM_ROOT', self.root),
                        patch.object(provision, 'STATE', self.root / 'state'),
                        patch.object(provision, 'stage')):
            context.start()
            self.addCleanup(context.stop)
        self.state = {'xui_version': 'v3.12.0', 'ssh_ports': [22, 2222]}
        self.ssh = provision.host(provision.SSH_JAIL)

    def test_setup_loads_only_bob_jails_and_leaves_existing_override(self):
        operator_config = provision.host(provision.JAIL_LOCAL)
        operator_config.parent.mkdir(parents=True)
        operator_config.write_text('[recidive]\nenabled = true\n')
        with patch.object(provision, 'run', return_value='ok') as command:
            provision.security(self.state)
            changes = [call.args for call in command.call_args_list]
            self.assertEqual(changes, [
                ('systemctl', 'enable', '--now', 'fail2ban'),
                ('fail2ban-client', 'ping'),
                ('bash', provision.ROOT / 'vendor/3x-ui/x-ui.sh', 'setup-fail2ban', '--enable'),
                ('fail2ban-client', 'reload', '--if-exists', 'sshd'),
                ('fail2ban-client', 'status', 'sshd'),
                ('fail2ban-client', 'status', '3x-ipl'),
            ])
            self.assertEqual(self.ssh.read_text(), provision.ssh_jail(self.state))
            inode = self.ssh.stat().st_ino
            provision.security(self.state)
            self.assertEqual(self.ssh.stat().st_ino, inode)
        self.assertEqual(operator_config.read_text(), '[recidive]\nenabled = true\n')

    def test_missing_jail_cannot_complete_security_even_when_setup_exits_zero(self):
        save(provision.STATE / 'state.json', self.state)

        def run(*args, **kwargs):
            if args == ('fail2ban-client', 'status', '3x-ipl'):
                raise CommandError('fail2ban-client', 255)
            return 'ok'

        with patch.object(provision, 'run', side_effect=run), self.assertRaises(CommandError):
            provision.secure(self.state)
        self.assertEqual(self.state['security_steps'], [])

    def test_foreign_shared_section_prevents_vendor_cleanup(self):
        path = provision.host('/etc/fail2ban/jail.conf')
        path.parent.mkdir(parents=True)
        path.write_text('[3x-ipl]\nenabled = false\n')
        with patch.object(provision, 'run') as command, self.assertRaises(InstallError):
            provision.security(self.state)
        command.assert_not_called()
        self.assertEqual(path.read_text(), '[3x-ipl]\nenabled = false\n')

    def test_symlinked_vendor_file_prevents_upstream_write(self):
        target = self.root / 'operator.conf'
        target.write_text('[sshd]\nenabled = true\n')
        path = provision.host(provision.IPLIMIT_FILES[0])
        path.parent.mkdir(parents=True)
        path.symlink_to(target)
        with patch.object(provision, 'run') as command, self.assertRaises(InstallError):
            provision.security(self.state)
        command.assert_not_called()
        self.assertEqual(target.read_text(), '[sshd]\nenabled = true\n')

    def test_older_cli_keeps_the_installed_setup_command(self):
        self.state['xui_version'] = 'v3.11.0'
        with patch.object(provision, 'run', return_value='ok') as command:
            provision.security(self.state)
        self.assertEqual([call.args for call in command.call_args_list], [
            ('systemctl', 'enable', '--now', 'fail2ban'),
            ('fail2ban-client', 'ping'),
            ('/usr/bin/x-ui', 'setup-fail2ban'),
            ('fail2ban-client', 'reload', '--if-exists', 'sshd'),
            ('fail2ban-client', 'status', 'sshd'),
            ('fail2ban-client', 'status', '3x-ipl'),
        ])

    def test_ssh_jail_mode_is_restored_without_rewriting_matching_content(self):
        self.ssh.parent.mkdir(parents=True)
        self.ssh.write_text(provision.ssh_jail(self.state))
        self.ssh.chmod(0o600)
        with patch.object(provision, 'run', return_value='ok'):
            provision.security(self.state)
        self.assertEqual(self.ssh.stat().st_mode & 0o777, 0o644)
        inode = self.ssh.stat().st_ino
        with patch.object(provision, 'run', return_value='ok'):
            provision.security(self.state)
        self.assertEqual(self.ssh.stat().st_ino, inode)
