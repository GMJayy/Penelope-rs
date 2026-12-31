class Stream:
	def __init__(self, _id, _session=None):
		self.id = _id
		self.max_payload = Messenger.MAX_PAYLOAD - len(_id)
		self.writebuf = None
		self.feed_thread = None
		self._feed_lock = threading.Lock()
		self.session = _session
		self.read_closed = True
		self.write_closed = True
		self._read = self._write = None
		self._read, self._write = os.pipe()
		self.read_closed = False
		self.write_closed = False

		if self.session is None:
			self.writefunc = lambda data: respond(self.id + data)
			cloexec(self._write)
			cloexec(self._read)
		else:
			self.writefunc = lambda data: self.session.send(Messenger.message(Messenger.STREAM, self.id + data))

	def __lshift__(self, data):
		self._feed_lock.acquire()
		try:
			if self.writebuf is None:
				self.writebuf = queue.Queue()
			self.writebuf.put(data)
			if self.feed_thread is None:
				self.feed_thread = threading.Thread(target=self.feed, name="feed stream -> " + repr(self.id))
				self.feed_thread.start()
		finally:
			self._feed_lock.release()

	def feed(self):
		while True:
			data = self.writebuf.get()
			if not data:
				self.close_write()
				break
			try:
				os.write(self._write, data)
			except OSError:
				break

	def fileno(self):
		return self._read

	def write(self, data):
		while len(data) > self.max_payload:
			self.writefunc(data[:self.max_payload])
			data = data[self.max_payload:]
		self.writefunc(data)

	def close_write(self):
		if not self.write_closed:
			self.write_closed = True
			try:
				os.close(self._write)
			except OSError:
				pass

	def close(self):
		self.close_read()
		self.close_write()

	def __del__(self):
		self.close()

	def close_read(self):
		if not self.read_closed:
			self.read_closed = True
			try:
				os.close(self._read)
			except OSError:
				pass

	def read(self, n):
		try:
			data = os.read(self._read, n)
		except OSError:
			return "".encode()
		if not data:
			self.close_read()
		return data

