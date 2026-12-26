//! Reusable accumulator for optional deep attribution fields on history frames.

use crate::model::ProcFrame;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeepAttribution {
    pub ppid: Option<u32>,
    pub uid: Option<u32>,
    pub user: Option<String>,
    pub exe: Option<String>,
    pub exe_inode: Option<u64>,
    pub exe_device: Option<u64>,
    pub exe_hash: Option<String>,
    pub net_ns: Option<String>,
    pub container_id: Option<String>,
}

impl DeepAttribution {
    pub fn from_frame(frame: &ProcFrame) -> Self {
        Self {
            ppid: frame.ppid,
            uid: frame.uid,
            user: frame.user.clone(),
            exe: frame.exe.clone(),
            exe_inode: frame.exe_inode,
            exe_device: frame.exe_device,
            exe_hash: frame.exe_hash.clone(),
            net_ns: frame.net_ns.clone(),
            container_id: frame.container_id.clone(),
        }
    }

    /// Merge observed values from a newer frame. Missing values keep the last
    /// observed value, so older frames without deep fields do not erase data.
    pub fn merge_frame(&mut self, frame: &ProcFrame) {
        if frame.ppid.is_some() {
            self.ppid = frame.ppid;
        }
        if frame.uid.is_some() {
            self.uid = frame.uid;
        }
        if frame.user.is_some() {
            self.user = frame.user.clone();
        }
        if frame.exe.is_some() {
            self.exe = frame.exe.clone();
        }
        if frame.exe_inode.is_some() {
            self.exe_inode = frame.exe_inode;
        }
        if frame.exe_device.is_some() {
            self.exe_device = frame.exe_device;
        }
        if frame.exe_hash.is_some() {
            self.exe_hash = frame.exe_hash.clone();
        }
        if frame.net_ns.is_some() {
            self.net_ns = frame.net_ns.clone();
        }
        if frame.container_id.is_some() {
            self.container_id = frame.container_id.clone();
        }
    }
}
