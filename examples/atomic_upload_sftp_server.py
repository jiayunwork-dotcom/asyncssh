#!/usr/bin/env python3.10
#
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

# To run this program, the file ``ssh_host_key`` must exist with an SSH
# private key in it to use as a server host key. An SSH host certificate
# can optionally be provided in the file ``ssh_host_key-cert.pub``.
#
# The file ``ssh_user_ca`` must exist with a cert-authority entry of
# the certificate authority which can sign valid client certificates.

import asyncio
import asyncssh
import os
import sys

# Directory received files are published into. It must exist before the
# server starts and be a flat Linux directory containing only regular
# files. Files are staged privately and renamed into place atomically.
UPLOAD_ROOT = '/var/spool/asyncssh-uploads'


def sftp_factory(chan: asyncssh.SSHServerChannel) -> asyncssh.SFTPServer:
    """Create an atomic-upload SFTP/SCP server for a new channel"""

    return asyncssh.SFTPServer(chan, chroot=UPLOAD_ROOT,
                              atomic_uploads=True)


async def start_server() -> None:
    os.makedirs(UPLOAD_ROOT, exist_ok=True)

    await asyncssh.listen('', 8022, server_host_keys=['ssh_host_key'],
                          authorized_client_keys='ssh_user_ca',
                          sftp_factory=sftp_factory, allow_scp=True)


loop = asyncio.new_event_loop()

try:
    loop.run_until_complete(start_server())
except (OSError, asyncssh.Error) as exc:
    sys.exit('Error starting server: ' + str(exc))

loop.run_forever()
