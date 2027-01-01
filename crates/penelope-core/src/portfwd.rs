//! Local port forwarding through the Python agent (mirrors the Python
//! `Session.portfwd` implementation).
//!
//! A local TCP listener accepts client connections; every connection opens
//! three agent streams and runs a Python relay on the target that connects to
//! the remote endpoint and pipes data between the streams and the socket.

use crate::util::rand_alpha;

/// Python code executed on the target to relay one forwarded connection.
///
/// `stdin_stream` carries client data to the remote socket, `stdout_stream`
/// carries remote data back, `stderr_stream` reports errors. EOF (empty
/// stream frame) on stdin closes the write side of the remote socket; remote
/// EOF sends an empty stdout frame back.
pub fn relay_code(rhost: &str, rport: u16, buf_size: usize) -> String {
    let host = escape_py(rhost);
    format!(
        r#"import socket, select, errno, sys
# Dual-stack: resolve the host and try every address family in order.
_addrs = []
try:
    for _info in socket.getaddrinfo('{host}', {rport}, 0, socket.SOCK_STREAM):
        _addrs.append(_info[4])
except socket.error:
    _addrs = []
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
connected = False
for _addr in _addrs:
    try:
        client = socket.socket(_addr[0], socket.SOCK_STREAM)
        client.connect(_addr)
        connected = True
        break
    except socket.error:
        continue
if connected:
    client.setblocking(False)
    pending = "".encode()
    stdin_done = False
    wr_shutdown = False
    remote_done = False
    while True:
        rlist = []
        if not remote_done:
            rlist.append(client)
        if not stdin_done and not pending:
            rlist.append(stdin_stream)
        wlist = []
        if pending:
            wlist.append(client)
        if not rlist and not wlist:
            break
        readables, writables, _ = select.select(rlist, wlist, [])
        if stdin_stream in readables:
            data = stdin_stream.read({buf_size})
            if not data:
                stdin_done = True
            else:
                pending = pending + data
        if client in writables:
            try:
                pending = pending[client.send(pending):]
            except socket.error:
                if sys.exc_info()[1].args[0] not in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
        if stdin_done and not pending and not wr_shutdown:
            try:
                client.shutdown(socket.SHUT_WR)
            except socket.error:
                pass
            wr_shutdown = True
        if client in readables:
            try:
                data = client.recv({buf_size})
            except socket.error:
                if sys.exc_info()[1].args[0] not in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
            else:
                if not data:
                    remote_done = True
                else:
                    stdout_stream.write(data)
    client.close()
else:
    stdout_stream.write(b"")
    stderr_stream.write(b"portfwd: cannot connect to {host}:{rport}\n")
"#
    )
}

/// Unique marker name used to tag the relay exec in logs.
pub fn forwarding_marker() -> String {
    rand_alpha(8).unwrap_or_else(|_| "portfwd".to_string())
}

/// Escape a host string for embedding in single-quoted Python.
fn escape_py(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_code_connects_to_target() {
        let code = relay_code("127.0.0.1", 3306, 32768);
        // Dual-stack resolver: connects come from getaddrinfo results.
        assert!(code.contains("socket.getaddrinfo('127.0.0.1', 3306"));
        assert!(code.contains("client.connect(_addr)"));
        assert!(code.contains("stdin_stream.read(32768)"));
        assert!(code.contains("stdout_stream.write(data)"));
    }

    #[test]
    fn relay_code_escapes_host() {
        let code = relay_code("evil'h", 80, 1024);
        assert!(code.contains("evil\\'h"));
    }
}
