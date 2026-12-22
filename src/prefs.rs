//! A small JSON file the app remembers things in (theme, window choices, recent entries).
//! Missing or garbled means defaults, but a garbled file is never written over: the first save
//! keeps it aside as `prefs.json.broken` (replacing an older copy, as in VibeBackup), and the
//! window says so (a file that turns garbled while the window is open too: `take_garbled`). A
//! file that is there but cannot be read right now is never overwritten. The window's changes
//! are kept as changes, not as a merged value: every write reads the file afresh and puts the
//! unwritten changes onto what it read, so another instance's prefs stay, even when this window
//! started on defaults because the file could not be read then. Writes
//! happen off the UI thread, whole or not at all.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// One change of this window's to the prefs (set a field, remember an entry), applied onto the
/// newest prefs right before each write.
pub type Change<T> = Arc<dyn Fn(&mut T) + Send + Sync>;

pub struct Store<T> {
    path: PathBuf,
    /// This window's changes that are not in the file yet, oldest first.
    changes: Arc<Mutex<Vec<Change<T>>>>,
    /// This window's prefs as last loaded or written: what the changes go onto when the file is
    /// missing or garbled.
    own: Arc<Mutex<T>>,
    write: Arc<Mutex<()>>,
    /// `load` found the file garbled.
    broken: Arc<AtomicBool>,
    /// The last `load` found the file there but could not read it: what Windows said.
    unread: Arc<Mutex<Option<String>>>,
    /// The garbled file `load` found (told at start); cleared once a good file is written.
    noted: Arc<AtomicBool>,
    /// A garbled file was kept aside and the good one not written yet.
    aside: Arc<AtomicBool>,
    /// A garbled file was kept aside and replaced that nobody has told the user about yet.
    garbled_new: Arc<AtomicBool>,
    /// Stopped (`stop`): nothing more is written but a write already inside `write_atomic`; set
    /// at exit when the window stops waiting for its writer.
    stopped: Arc<AtomicBool>,
    /// How many writes landed (the prefs writer writes once per burst of changes).
    written: Arc<AtomicUsize>,
    /// Reads the file but never writes anything (a portable copy in a folder it cannot write to):
    /// the changes live in memory and are gone at exit.
    memory_only: bool,
    /// A memory-only store has put changes onto its own prefs: `load` hands those back, not the
    /// file.
    applied: Arc<AtomicBool>,
}

impl<T> Clone for Store<T> {
    fn clone(&self) -> Self {
        Store {
            path: self.path.clone(),
            changes: self.changes.clone(),
            own: self.own.clone(),
            write: self.write.clone(),
            broken: self.broken.clone(),
            unread: self.unread.clone(),
            noted: self.noted.clone(),
            aside: self.aside.clone(),
            garbled_new: self.garbled_new.clone(),
            stopped: self.stopped.clone(),
            written: self.written.clone(),
            memory_only: self.memory_only,
            applied: self.applied.clone(),
        }
    }
}

/// A lock that a panic elsewhere does not turn into a second one (the test rigs flush in Drop).
fn lock<X>(m: &Mutex<X>) -> MutexGuard<'_, X> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Where a garbled file is kept: `prefs.json.broken`.
pub fn broken_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".broken");
    path.with_file_name(name)
}

/// Defaults when the file is missing or garbled; an error when it is there but unreadable now.
pub fn read<T: DeserializeOwned + Default>(path: &Path) -> std::io::Result<T> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(serde_json::from_str(&t).unwrap_or_default()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::InvalidData => Ok(T::default()),
        Err(e) => Err(e),
    }
}

/// Whole or not at all: a crash or a power cut mid-write leaves the old file. The temp file sits
/// beside the target and is this process's own (named by its id, and made create-new), so
/// neither a second instance writing at the same moment nor a file of the user's that happens to
/// have its name is ever written into or removed: a name already taken moves on to the next.
/// It is on the disk (`sync_all`, FlushFileBuffers) before it takes the name, so a power cut
/// right after cannot leave the name on zeros, and it is removed on every error. std's
/// rename replaces with POSIX semantics on NTFS: a reader holding the file open (another
/// instance, a scanner) does not block it, where MoveFileExW is refused. The new file takes the
/// folder's attributes and ACL, as before.
pub fn write_atomic(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let pid = std::process::id();
    let mut n = 0;
    let (tmp, mut file) = loop {
        let tmp = path.with_extension(if n == 0 { format!("{pid}.tmp") } else { format!("{pid}-{n}.tmp") });
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 20 => n += 1,
            Err(e) => return Err(e),
        }
    };
    let r = file.write_all(body).and_then(|_| file.sync_all());
    drop(file);
    let r = r.and_then(|_| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// How long a write waits for the command line's lock beside the file (`cross_lock`).
pub const CROSS_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The lock beside `path` (`<name>.lock`, the one the command line takes: the guard's
/// `lock_or_busy_at` through the folder held as itself), waited for at most `CROSS_WAIT`.
/// `Ok(Some(lock))`: held until it drops; `Err`: not taken within the wait, with what Windows said
/// last, or None when another holds it, or its holder is just letting go of it (the guard answers
/// `Busy` for both), or `stopped` (every answer but the ones below is tried again within the
/// wait); `Ok(None)`: it can never be taken (the folder
/// is not one the guard holds or can make, such as a profile on a server, or a link, a
/// folder or a file with another name sits at the lock's name): the write goes on unlocked, as
/// before, since the command line refuses to change the file then.
pub(crate) fn cross_lock(path: &Path, stopped: &AtomicBool) -> Result<Option<crate::cli_guard::Lock>, Option<std::io::Error>> {
    use crate::cli_guard as guard;
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { return Ok(None) };
    let mut lock_name = name.to_os_string();
    lock_name.push(".lock");
    let Some(lock_name) = lock_name.to_str().map(str::to_string) else { return Ok(None) };
    let start = std::time::Instant::now();
    if stopped.load(Ordering::SeqCst) {
        return Err(None);
    }
    // The folder is held once for the whole wait (made when missing, so the very first save of a
    // fresh profile takes the lock too: unlocked, a first change and a command line's change at
    // the same instant lost one; a folder that cannot be made writes unlocked, and fails, as
    // before), the lock polled inside it: 20 ms apart for the first second, then 100 ms. A lock
    // file being deleted by its holder is `Busy` here (`lock_or_busy`), never a link-like answer,
    // so the "never" answers count at once (a write taken unlocked on such a look once lost a
    // command line's change: with `lock` that moment looked like a link).
    // The guard makes the folder but not a missing one above it: a fresh portable copy's
    // `VibeDNS-data` is made first (one folder; in the profile that is AppData, always there).
    if let Some(up) = dir.parent() {
        let _ = std::fs::create_dir(up);
    }
    let Ok(folder) = guard::own_folder(dir, &[], true) else { return Ok(None) };
    loop {
        // Stopped (the exit gave up): no lock is taken any more.
        if stopped.load(Ordering::SeqCst) {
            return Err(None);
        }
        let refused = match folder.lock_or_busy(&lock_name) {
            Ok(l) => return Ok(Some(l)),
            Err(guard::AtError::Link | guard::AtError::NotAFile | guard::AtError::NotAFolder | guard::AtError::Name) => return Ok(None),
            Err(guard::AtError::Io(e)) => Some(e),
            Err(guard::AtError::Missing) => Some(std::io::ErrorKind::NotFound.into()),
            Err(guard::AtError::Busy | guard::AtError::Exists) => None,
        };
        let waited = start.elapsed();
        if waited >= CROSS_WAIT {
            return Err(refused);
        }
        let pause = if waited < std::time::Duration::from_secs(1) { 20 } else { 100 };
        std::thread::sleep(std::time::Duration::from_millis(pause));
    }
}

/// The file as it is now: `Some(Some(bytes))`, `Some(None)` when it is not there, `None` when it
/// cannot be read now.
type Seen = Option<Option<Vec<u8>>>;

fn file_now(path: &Path) -> Seen {
    match std::fs::read(path) {
        Ok(b) => Some(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

impl<T: Serialize + DeserializeOwned + Default + Clone + PartialEq + Send + 'static> Store<T> {
    /// `todo` put in order onto the file read afresh, with what was read (`Seen`) and whether it was
    /// garbled: a missing or garbled file gives this window's own prefs (a garbled one is kept aside
    /// only when its replacement is written, `flush`); None while the file cannot be read (nothing
    /// is written).
    fn onto_file(&self, todo: &[Change<T>]) -> Option<(Seen, T, bool)> {
        let (seen, mut v, garbled) = match std::fs::read(&self.path) {
            Ok(b) => match serde_json::from_slice::<T>(&b) {
                Ok(v) => (Some(Some(b)), v, false),
                Err(_) => (Some(Some(b)), lock(&self.own).clone(), true),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Some(None), lock(&self.own).clone(), false),
            Err(_) => return None,
        };
        for f in todo {
            f(&mut v);
        }
        Some((seen, v, garbled))
    }

    pub fn new(path: PathBuf) -> Store<T> {
        Store {
            path,
            changes: Default::default(),
            own: Default::default(),
            write: Default::default(),
            broken: Default::default(),
            unread: Default::default(),
            noted: Default::default(),
            aside: Default::default(),
            garbled_new: Default::default(),
            stopped: Default::default(),
            written: Default::default(),
            memory_only: false,
            applied: Default::default(),
        }
    }

    /// A store that reads `path` but never writes anything, no temp file, no lock, no `.broken`
    /// copy (a portable copy in a folder it cannot write to): the window's changes live in memory
    /// and are lost at exit.
    pub fn memory_only(path: PathBuf) -> Store<T> {
        Store { memory_only: true, ..Store::new(path) }
    }

    pub fn is_memory_only(&self) -> bool {
        self.memory_only
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The prefs, defaults when missing, garbled or unreadable now. Reads only; a garbled file
    /// is noted (`broken`) and kept aside by the first write, an unreadable one is noted (`unread`).
    pub fn load(&self) -> T {
        // Memory only, once changed: the changes are the prefs (nothing is ever written back).
        if self.memory_only && self.applied.load(Ordering::SeqCst) {
            return lock(&self.own).clone();
        }
        let file = std::fs::read(&self.path);
        *lock(&self.unread) = file.as_ref().err().filter(|e| e.kind() != std::io::ErrorKind::NotFound).map(|e| e.to_string());
        let v = match file {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|_| {
                // Memory only: a garbled file is never set aside, so there is nothing to say.
                if !self.memory_only {
                    self.broken.store(true, Ordering::Relaxed);
                }
                self.noted.store(true, Ordering::SeqCst);
                T::default()
            }),
            Err(_) => T::default(),
        };
        *lock(&self.own) = v.clone();
        v
    }

    /// `load` found the file garbled (the window tells the user).
    pub fn broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }

    /// Why the last `load` could not read a file that is there (the window tells the user: it then
    /// runs on the defaults, so on resolvers the user may have switched off).
    pub fn unread(&self) -> Option<String> {
        lock(&self.unread).clone()
    }

    /// Whether a garbled file was kept aside and replaced since this was last asked (not the one
    /// `load` found at start, which the window tells by `broken`): the window says so once.
    pub fn take_garbled(&self) -> bool {
        self.garbled_new.swap(false, Ordering::SeqCst)
    }

    /// One change of this window's: kept until it is in the file, and written now (`flush`). Call
    /// it off the UI thread (it reads the file).
    pub fn change(&self, f: Change<T>) {
        lock(&self.changes).push(f);
        self.flush();
    }

    /// One change of this window's, kept until it is in the file but not written now: the next
    /// `flush` writes it with every other change waiting, in order (one write for a burst, the
    /// last value of each setting winning). Never touches the disk, so the window's thread may
    /// call it.
    pub fn queue(&self, f: Change<T>) {
        lock(&self.changes).push(f);
    }

    /// From now on nothing is written: `flush` checks it after taking the store's write and again
    /// right before writing, so only a write already inside `write_atomic` can still land (whole
    /// or not at all; `settle` waits for it). Changes still waiting are lost, as they are when the
    /// process ends.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    /// Whether `stop` was called.
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Whether changes of this window's wait to be written (a write that met the command line's
    /// lock held, or a file that could not be read): the writer thread tries again by itself.
    pub fn waiting(&self) -> bool {
        !lock(&self.changes).is_empty()
    }

    /// How many writes have landed (`write_file`).
    pub fn writes(&self) -> usize {
        self.written.load(Ordering::SeqCst)
    }

    /// The one way this store writes its file (`write_atomic`), a landed write counted here,
    /// where it happens, so every route that writes counts.
    fn write_file(&self, body: &[u8]) -> std::io::Result<()> {
        write_atomic(&self.path, body)?;
        self.written.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Waits until no write of this store is under way (takes the store's write and lets it go
    /// at once), at most `limit`: the test rigs call it after `finish_prefs` before they remove
    /// their folder, so a write that was already inside `write_atomic` at a give-up has landed
    /// first. True when no write was under way by then.
    pub fn settle(&self, limit: std::time::Duration) -> bool {
        let until = std::time::Instant::now() + limit;
        loop {
            match self.write.try_lock() {
                Ok(_) | Err(std::sync::TryLockError::Poisoned(_)) => return true,
                Err(std::sync::TryLockError::WouldBlock) if std::time::Instant::now() < until => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(std::sync::TryLockError::WouldBlock) => return false,
            }
        }
    }

    /// Write the unwritten changes: read the file afresh, put every change onto it in order,
    /// write the result, and only then forget the changes. While the file cannot be read nothing
    /// is written and the changes wait for the next write (one still waiting at exit is lost:
    /// never this window's defaults over a file it could not read). A garbled file is kept aside
    /// first (never written over), and a garbled or missing one is replaced by this window's
    /// own prefs with the changes.
    pub fn flush(&self) {
        let _w = lock(&self.write);
        // Stopped while this waited for the write: nothing more lands.
        if self.stopped() {
            return;
        }
        let n = lock(&self.changes).len();
        if n == 0 {
            return;
        }
        // Memory only: the changes go onto this window's own prefs, and nothing touches the disk.
        if self.memory_only {
            let todo: Vec<Change<T>> = lock(&self.changes).drain(..n).collect();
            let mut own = lock(&self.own);
            for f in &todo {
                f(&mut own);
            }
            self.applied.store(true, Ordering::SeqCst);
            return;
        }
        // Across processes: the lock the command line takes beside the file while it changes it
        // (`prefs.json.lock`), so a window's save and a `resolvers add` at the same instant are never
        // written at once. The changes are put onto a fresh read first (nothing held meanwhile);
        // then the lock is taken (waited for at most `CROSS_WAIT`: not taken by then, nothing is
        // written now and the changes wait, the writer trying again by itself) and the file read
        // again: unchanged, the result is written under the lock; changed meanwhile (the command
        // line's change landed), the changes go onto that once more, under the lock.
        let todo: Vec<Change<T>> = lock(&self.changes)[..n].to_vec();
        let Some((seen, v, garbled)) = self.onto_file(&todo) else { return };
        // Stopped while the changes were read and applied: nothing lands. Only a write already
        // inside `write_atomic` can still land after a stop (whole or not at all).
        if self.stopped() {
            return;
        }
        let Ok(_held) = cross_lock(&self.path, &self.stopped) else { return };
        // The exit may have given up while this waited for the lock: nothing more is done.
        if self.stopped() {
            return;
        }
        let (v, garbled) = if file_now(&self.path) != seen {
            match self.onto_file(&todo) {
                Some((_, v, g)) => (v, g),
                None => return,
            }
        } else {
            (v, garbled)
        };
        // Stopped while the changes went onto the new content: nothing lands.
        if self.stopped() {
            return;
        }
        // A garbled file is kept aside (replacing an older copy) only now, once, as its
        // replacement is written under the lock: never written over, and while it cannot be moved
        // (held by a program) nothing is written.
        if garbled {
            if std::fs::rename(&self.path, broken_path(&self.path)).is_err() {
                return;
            }
            self.aside.store(true, Ordering::SeqCst);
        }
        let ok = serde_json::to_vec_pretty(&v).map(|b| self.write_file(&b).is_ok()).unwrap_or(false);
        if ok {
            lock(&self.changes).drain(..n);
            *lock(&self.own) = v;
            // Kept aside and replaced: now it is true to say so (unless it is the one told at start).
            if self.aside.swap(false, Ordering::SeqCst) && !self.noted.load(Ordering::SeqCst) {
                self.garbled_new.store(true, Ordering::SeqCst);
            }
            self.noted.store(false, Ordering::SeqCst);
        }
    }
}
