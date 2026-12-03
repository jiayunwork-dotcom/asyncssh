# Copyright (c) 2025 by Ron Frederick <ronf@timeheart.net> and others.
#
# This program and the accompanying materials are made available under
# the terms of the Eclipse Public License v2.0 which accompanies this
# distribution and is available at:
#
#     http://www.eclipse.org/legal/epl-2.0/
#
# This program may also be made available under the following secondary
# licenses when the conditions for such availability set forth in the
# Eclipse Public License v2.0 are satisfied:
#
#    GNU General Public License, Version 2.0, or any later versions of
#    that license
#
# SPDX-License-Identifier: EPL-2.0 OR GPL-2.0-or-later
#
# Contributors:
#     Ron Frederick - initial implementation, API, and documentation

"""Unit tests for live host policy and replace_known_hosts"""

import asyncio

import asyncssh

from .server import Server, ServerTestCase

from .util import asynctest, echo


class _LivePolicyServer(Server):
    """SSH server which accepts sessions and direct TCP connections"""

    def session_requested(self):
        """Accept session requests, running the echo handler"""

        return echo

    def server_requested(self, listen_host, listen_port):
        """Reject requests to create remote listeners"""

        return False


class _TestLiveHostPolicy(ServerTestCase):
    """Unit tests for the live host policy feature"""

    @classmethod
    async def start_server(cls):
        """Start an SSH server to connect to"""

        return await cls.create_server(_LivePolicyServer, gss_host=())

    def _known_hosts(self, marker=''):
        """Build known_hosts text matching the test server's host key"""

        with open('skey.pub', 'rb') as f:
            skey = f.read().strip()

        host = f'[{self._server_addr}]:{self._server_port}'
        return f'{marker}{host} '.encode() + skey + b'\n'

    def _connect(self, known_hosts=None, **kwargs):
        """Open a live host policy connection to the test server"""

        if known_hosts is None:
            known_hosts = self._known_hosts()

        return self.connect(self._server_addr, self._server_port,
                            known_hosts=known_hosts,
                            live_host_policy=True, **kwargs)

    @asynctest
    async def test_connect(self):
        """Test connecting with a live host policy"""

        async with self._connect() as conn:
            self.assertEqual(conn.get_server_host_key(),
                             asyncssh.load_public_keys('skey.pub')[0])
            self.assertIsNone(await conn.replace_known_hosts(
                self._known_hosts()))

    @asynctest
    async def test_connect_with_str_data(self):
        """Test live host policy with known_hosts provided as str"""

        async with self._connect(self._known_hosts().decode()) as conn:
            await conn.replace_known_hosts('')
            await conn.replace_known_hosts(self._known_hosts().decode())

    @asynctest
    async def test_empty_rules_reject_new_channel(self):
        """Test replacing rules with empty text rejects new channels"""

        async with self._connect() as conn:
            # A channel handed to the caller before the replacement
            # continues to work afterwards.
            chan, _session = await self._open_session(conn)

            await conn.replace_known_hosts(b'')

            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.create_session(asyncssh.SSHClientSession)

            self.assertFalse(chan.is_closing())
            chan.close()

    async def _open_session(self, conn):
        """Open a session channel on a connection"""

        return await conn.create_session(asyncssh.SSHClientSession)

    @asynctest
    async def test_restore_trust_allows_new_channels(self):
        """Test regaining trust allows new channel requests again"""

        async with self._connect() as conn:
            await conn.replace_known_hosts(b'')

            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.create_session(asyncssh.SSHClientSession)

            await conn.replace_known_hosts(self._known_hosts())

            chan, _session = await conn.create_session(
                asyncssh.SSHClientSession)
            chan.close()

    @asynctest
    async def test_revoked_key_rejects_new_channel(self):
        """Test a revoked host key rejects new channels"""

        async with self._connect() as conn:
            await conn.replace_known_hosts(self._known_hosts('@revoked '))

            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.create_session(asyncssh.SSHClientSession)

    @asynctest
    async def test_revocation_takes_precedence(self):
        """Test @revoked wins when the same key is both trusted and revoked"""

        both = self._known_hosts() + self._known_hosts('@revoked ')

        async with self._connect() as conn:
            await conn.replace_known_hosts(both)

            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.create_session(asyncssh.SSHClientSession)

    @asynctest
    async def test_open_connection_checked(self):
        """Test open_connection is gated by the live host policy"""

        async with self._connect() as conn:
            await conn.replace_known_hosts(b'')

            with self.assertRaises(asyncssh.ChannelOpenError):
                await conn.open_connection('localhost', self._server_port)

    @asynctest
    async def test_invalid_replace_keeps_old_rules(self):
        """Test invalid replacement data leaves the old rules in effect"""

        async with self._connect() as conn:
            for bad in (123, b'\xff', b'host not-a-key\n',
                        b'@cert-authority host x\n',
                        b'garbage\n'):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        await conn.replace_known_hosts(bad)

            # The original rules remain valid, so a new channel works.
            chan, _session = await conn.create_session(
                asyncssh.SSHClientSession)
            chan.close()

    @asynctest
    async def test_replace_with_certificate_rejected(self):
        """Test certificate entries are not allowed in live policy data"""

        with open('skey-cert.pub', 'rb') as f:
            cert = f.read().strip()

        host = f'[{self._server_addr}]:{self._server_port}'
        data = host.encode() + b' ' + cert + b'\n'

        async with self._connect() as conn:
            with self.assertRaises(ValueError):
                await conn.replace_known_hosts(data)

    @asynctest
    async def test_replace_without_enabled_mode(self):
        """Test replace_known_hosts raises when the mode wasn't enabled"""

        async with self.connect() as conn:
            with self.assertRaises(ValueError):
                await conn.replace_known_hosts(self._known_hosts())

    @asynctest
    async def test_replace_on_closed_connection(self):
        """Test replace_known_hosts raises after the connection closes"""

        async with self._connect() as conn:
            pass

        self.assertTrue(conn.is_closed())

        with self.assertRaises(ValueError):
            await conn.replace_known_hosts(self._known_hosts())

    @asynctest
    async def test_invalid_initial_known_hosts(self):
        """Test invalid initial known_hosts data raises ValueError"""

        with self.assertRaises(ValueError):
            await self.connect(self._server_addr, self._server_port,
                               known_hosts=b'host not-a-key\n',
                               live_host_policy=True)

    @asynctest
    async def test_non_text_initial_known_hosts(self):
        """Test non-UTF-8 initial known_hosts data raises ValueError"""

        with self.assertRaises(ValueError):
            await self.connect(self._server_addr, self._server_port,
                               known_hosts=([], [], []),
                               live_host_policy=True)

    @asynctest
    async def test_callback_cannot_grant_trust(self):
        """Test host key validation callbacks don't grant live policy trust"""

        class _TrustingClient(asyncssh.SSHClient):
            """Client whose callback always accepts host keys"""

            def validate_host_public_key(self, host, addr, port, key):
                return True

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(self._server_addr, self._server_port,
                               client_factory=_TrustingClient,
                               known_hosts=b'', live_host_policy=True)

    @asynctest
    async def test_no_matching_trusted_key_rejects_connect(self):
        """Test connecting with no trusted key for the server is rejected"""

        other = asyncssh.load_public_keys('ckey.pub')[0]
        data = (f'[{self._server_addr}]:{self._server_port} '
                f'{other.export_public_key().decode()}').encode()

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(self._server_addr, self._server_port,
                               known_hosts=data, live_host_policy=True)

    @asynctest
    async def test_revoked_key_rejects_connect(self):
        """Test a revoked key rejects the initial key exchange"""

        with self.assertRaises(asyncssh.HostKeyNotVerifiable):
            await self.connect(self._server_addr, self._server_port,
                               known_hosts=self._known_hosts('@revoked '),
                               live_host_policy=True)

    @asynctest
    async def test_rekey_with_trusted_key(self):
        """Test re-exchange succeeds while the key stays trusted"""

        async with self._connect(rekey_bytes=1) as conn:
            await asyncio.sleep(0.1)
            conn.send_debug('test')
            await asyncio.sleep(0.1)

            self.assertIsNotNone(conn.get_server_host_key())

    @asynctest
    async def test_rekey_after_key_revoked_disconnects(self):
        """Test a re-exchange disconnects when the key lost trust"""

        close_exc = None
        close_event = asyncio.Event()

        class _CloseClient(asyncssh.SSHClient):
            """Client recording why its connection was lost"""

            def connection_lost(self, exc):
                nonlocal close_exc
                close_exc = exc
                close_event.set()

        async with self._connect(rekey_bytes=1,
                                 client_factory=_CloseClient) as conn:
            await conn.replace_known_hosts(b'')

            conn.send_debug('test')

            await asyncio.wait_for(close_event.wait(), timeout=5)

        self.assertIsInstance(close_exc, asyncssh.HostKeyNotVerifiable)

    @asynctest
    async def test_parallel_replacements_are_sequential(self):
        """Test parallel replacements behave as two complete replacements"""

        async with self._connect() as conn:
            await asyncio.gather(
                conn.replace_known_hosts(b''),
                conn.replace_known_hosts(self._known_hosts()))

            # The final rules must be one of the two complete rule sets,
            # and trusted rules must leave the connection usable.
            chan, _session = await conn.create_session(
                asyncssh.SSHClientSession)
            chan.close()

    @asynctest
    async def test_channel_open_during_untrusted_window(self):
        """Test a confirmation arriving after trust loss fails the channel"""

        from asyncssh.channel import SSHChannel

        delayed = []
        orig_process = SSHChannel.process_open_confirmation

        def delayed_process(self, send_chan, send_window, send_pktsize,
                            packet):
            """Hold back open confirmations until the test releases them"""

            delayed.append((self, send_chan, send_window,
                            send_pktsize, packet))

        SSHChannel.process_open_confirmation = delayed_process

        try:
            async with self._connect() as conn:
                # Trusted at request time: the open packet goes out and
                # the server's confirmation is held in limbo.
                task = asyncio.ensure_future(conn.create_session(
                    asyncssh.SSHClientSession))

                await asyncio.sleep(0.1)
                self.assertTrue(delayed)

                # Revoke trust while the confirmation is outstanding.
                await conn.replace_known_hosts(b'')

                # Now deliver the late confirmation; the channel must be
                # cleaned up and the request fail even though trust could
                # be restored afterwards.
                args = delayed[0]
                orig_process(*args)

                with self.assertRaises(asyncssh.ChannelOpenError):
                    await task

                # The late confirmation's channel must have been torn
                # down rather than lingering on the connection.
                await asyncio.sleep(0.05)
                self.assertEqual(conn._channels, {})

                # Restoring trust afterwards must not rescue the request.
                await conn.replace_known_hosts(self._known_hosts())
                self.assertTrue(task.done())
                with self.assertRaises(asyncssh.ChannelOpenError):
                    task.result()
        finally:
            SSHChannel.process_open_confirmation = orig_process

    @asynctest
    async def test_existing_channel_survives_replacement(self):
        """Test replacing rules doesn't close already open channels"""

        async with self._connect() as conn:
            chan, _session = await conn.create_session(
                asyncssh.SSHClientSession)

            await conn.replace_known_hosts(b'')
            await conn.replace_known_hosts(self._known_hosts('@revoked '))
            await conn.replace_known_hosts(self._known_hosts())

            self.assertFalse(chan.is_closing())
            chan.close()
            await chan.wait_closed()

    @asynctest
    async def test_mode_disabled_keeps_legacy_behavior(self):
        """Test connections without the mode behave exactly as before"""

        async with self.connect(known_hosts=(['skey.pub'], [], [])) as conn:
            self.assertIsNotNone(conn.get_server_host_key())

            chan, _session = await conn.create_session(
                asyncssh.SSHClientSession)
            chan.close()
