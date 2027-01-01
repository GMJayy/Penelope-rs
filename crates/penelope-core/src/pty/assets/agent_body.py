import os, sys, tty, pty, shlex, fcntl, errno, struct, signal, termios, select, threading
signal.signal(signal.SIGINT, signal.SIG_DFL)
signal.signal(signal.SIGQUIT, signal.SIG_DFL)
normalize_path = lambda path: os.path.normpath(os.path.expandvars(os.path.expanduser(path)))

if sys.version_info[0] == 2:
	import Queue as queue
else:
	import queue
try:
	import io
	bufferclass = io.BytesIO
except:
	import StringIO
	bufferclass = StringIO.StringIO

SHELL = __SHELL__
NET_BUF_SIZE = __NET_BUF_SIZE__
import hashlib
ENCRYPTED = __ENCRYPTED__

def _sha(data):
    return hashlib.sha256(data).digest()

__CIPHER__

if ENCRYPTED:
    _encbuf = bytearray()
else:
    _encbuf = None

__MESSENGER__
__STREAM__

def respond(_value, _type=Messenger.STREAM):
	wlock.acquire()
	_msg = Messenger.message(_type, _value)
	if ENCRYPTED:
		_msg = enc_frame(_msg)
	outbuf.seek(0, 2)
	outbuf.write(_msg)
	if not pty.STDOUT_FILENO in wlist:
		wlist.append(pty.STDOUT_FILENO)
		os.write(control_in, "1".encode())
	wlock.release()

def cloexec(fd):
	try:
		flags = fcntl.fcntl(fd, fcntl.F_GETFD)
		fcntl.fcntl(fd, fcntl.F_SETFD, flags | fcntl.FD_CLOEXEC)
	except:
		pass

shell_pid, master_fd = pty.fork()
if shell_pid == pty.CHILD:
	os.execl(SHELL, SHELL, '-i')
try:
	tty.setraw(pty.STDIN_FILENO)
except:
	pass
try:
	signal.signal(signal.SIGCHLD, signal.SIG_IGN)
except:
	pass

try:
	streams = dict()
	messenger = Messenger(bufferclass)
	outbuf = bufferclass()
	ttybuf = bufferclass()

	wlock = threading.Lock()
	control_out, control_in = os.pipe()
	cloexec(control_out)
	cloexec(control_in)

	rlist = [control_out, master_fd, pty.STDIN_FILENO]
	wlist = []
	for fd in (master_fd, pty.STDIN_FILENO, pty.STDOUT_FILENO, pty.STDERR_FILENO):
		flags = fcntl.fcntl(fd, fcntl.F_GETFL)
		fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
		cloexec(fd)

	while True:
		try:
			rfds, wfds, _ = select.select(rlist, wlist, [])
		except Exception:
			for _fdlist in (rlist, wlist):
				for _fd in _fdlist[:]:
					try:
						select.select([_fd], [], [], 0)
					except Exception:
						_fdlist.remove(_fd)
			continue

		for readable in rfds:
			if readable is control_out:
				os.read(control_out, 1)

			elif readable is master_fd:
				try:
					data = os.read(master_fd, NET_BUF_SIZE)
				except OSError:
					e = sys.exc_info()[1]
					if e.args and e.args[0] in (errno.EAGAIN, errno.EWOULDBLOCK):
						continue
					data = ''.encode()
				respond(data, Messenger.SHELL)
				if not data:
					rlist.remove(master_fd)
					try:
						os.close(master_fd)
					except:
						pass

			elif readable is pty.STDIN_FILENO:
				try:
					data = os.read(pty.STDIN_FILENO, NET_BUF_SIZE)
				except OSError:
					e = sys.exc_info()[1]
					if e.args and e.args[0] in (errno.EAGAIN, errno.EWOULDBLOCK):
						continue
					data = None
				if not data:
					rlist.remove(pty.STDIN_FILENO)
					break

				if ENCRYPTED and data:
					_encbuf.extend(data)
					_plain = bytearray()
					while len(_encbuf) >= 4:
						_total = struct.unpack('!I', bytes(_encbuf[:4]))[0]
						if _total < 28 or _total > 4194304:
							_encbuf.pop(0)
							continue
						if len(_encbuf) < 4 + _total:
							break
						_rec = bytes(_encbuf[4:4 + _total])
						del _encbuf[:4 + _total]
						_f = dec_frame(_rec)
						if _f is not None:
							_plain.extend(_f)
					data = bytes(_plain)
				messages = messenger.feed(data)
				for _type, _value in messages:
					if _type == Messenger.SHELL:
						ttybuf.seek(0, 2)
						ttybuf.write(_value)
						if not master_fd in wlist:
							wlist.append(master_fd)

					elif _type == Messenger.RESIZE:
						# Host sends rows,cols as !HH (4 bytes); the ioctl
						# wants a native winsize of 4 unsigned shorts.
						if len(_value) >= 4:
							_r, _c = struct.unpack('!HH', _value[:4])
							fcntl.ioctl(master_fd, termios.TIOCSWINSZ,
								struct.pack('HHHH', _r, _c, 0, 0))

					elif _type == Messenger.EXEC:
						sb = str(Messenger.STREAM_BYTES)
						header_size = 1 + int(sb) * 3
						__type, stdin_stream_id, stdout_stream_id, stderr_stream_id = struct.unpack(
							'!c' + (sb + 's') * 3,
							_value[:header_size]
						)
						cmd = _value[header_size:]

						if not stdin_stream_id in streams:
							streams[stdin_stream_id] = Stream(stdin_stream_id)
						if not stdout_stream_id in streams:
							streams[stdout_stream_id] = Stream(stdout_stream_id)
						if not stderr_stream_id in streams:
							streams[stderr_stream_id] = Stream(stderr_stream_id)

						stdin_stream = streams[stdin_stream_id]
						stdout_stream = streams[stdout_stream_id]
						stderr_stream = streams[stderr_stream_id]

						rlist.append(stdout_stream)
						rlist.append(stderr_stream)

						if __type == 'S'.encode():
							pid = os.fork()
							if pid == 0:
								# 7a: restore default handlers - SIG_IGN
								# was set for the agent main loop and is
								# inherited across fork/exec.
								signal.signal(signal.SIGCHLD, signal.SIG_DFL)
								signal.signal(signal.SIGINT, signal.SIG_DFL)
								signal.signal(signal.SIGQUIT, signal.SIG_DFL)
								os.dup2(stdin_stream._read, 0)
								os.dup2(stdout_stream._write, 1)
								os.dup2(stderr_stream._write, 2)
								os.execl(__SH__, "sh", "-c", cmd)
								os._exit(1)
							stdin_stream.close_read()
							stdout_stream.close_write()
							stderr_stream.close_write()

						elif __type == 'P'.encode():
							def run(stdin_stream, stdout_stream, stderr_stream):
								try:
									__EXEC__
								except:
									stderr_stream << (str(sys.exc_info()[1]) + "\n").encode()
								stdin_stream.close_read()
								stdin_stream << "".encode()
								streams.pop(stdin_stream.id, None)
								stdout_stream << "".encode()
								stderr_stream << "".encode()
							threading.Thread(target=run, args=(stdin_stream, stdout_stream, stderr_stream)).start()

					# Incoming streams
					elif _type == Messenger.STREAM:
						stream_id, data = _value[:Messenger.STREAM_BYTES], _value[Messenger.STREAM_BYTES:]
						target_stream = streams.get(stream_id)
						if target_stream is not None:
							target_stream << data
							if not data:
								streams.pop(stream_id, None)

			# Outgoing streams
			else:
				data = readable.read(NET_BUF_SIZE)
				readable.write(data)
				if not data:
					rlist.remove(readable)
					streams.pop(readable.id, None)

		else:
			for writable in wfds:

				if writable is pty.STDOUT_FILENO:
					sendbuf = outbuf
					wlock.acquire()

				elif writable is master_fd:
					sendbuf = ttybuf

				try:
					sent = os.write(writable, sendbuf.getvalue())
				except OSError:
					e = sys.exc_info()[1]
					if not (e.args and e.args[0] in (errno.EAGAIN, errno.EWOULDBLOCK)):
						wlist.remove(writable)
					if sendbuf is outbuf:
						wlock.release()
					continue

				sendbuf.seek(sent)
				remaining = sendbuf.read()
				sendbuf.seek(0)
				sendbuf.truncate()
				sendbuf.write(remaining)
				if not remaining:
					wlist.remove(writable)
				if sendbuf is outbuf:
					wlock.release()
			continue
		break
except:
	_, e, t = sys.exc_info()
	import traceback
	traceback.print_exc()
	traceback.print_stack()
try:
	os.close(master_fd)
except:
	pass
os._exit(0)


