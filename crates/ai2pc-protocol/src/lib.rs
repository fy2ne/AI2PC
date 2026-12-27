use serde::{Deserialize, Serialize};

pub mod diff;
pub mod ipc;
pub mod keys;
pub mod scene;
pub mod wire;

pub const PROTOCOL_VERSION: &str = "AI2PC/3.0";

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NodeType {
    Container,
    Button,
    InputField,
    Text,
    Image,
    List,
    Icon,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IntegrityLevel {
    Trusted,
    Untrusted,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConfidentialityLevel {
    Public,
    Internal,
    Secret,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Taint {
    pub integrity: IntegrityLevel,
    pub confidentiality: ConfidentialityLevel,
}

impl Taint {
    pub const fn new(integrity: IntegrityLevel, confidentiality: ConfidentialityLevel) -> Self {
        Self {
            integrity,
            confidentiality,
        }
    }

    /// Monotonic lattice join: higher untrustedness and confidentiality always win.
    pub const fn join(self, other: Self) -> Self {
        let integrity = match (self.integrity, other.integrity) {
            (IntegrityLevel::Trusted, IntegrityLevel::Trusted) => IntegrityLevel::Trusted,
            _ => IntegrityLevel::Untrusted,
        };
        let confidentiality = match (self.confidentiality, other.confidentiality) {
            (ConfidentialityLevel::Secret, _) | (_, ConfidentialityLevel::Secret) => {
                ConfidentialityLevel::Secret
            }
            (ConfidentialityLevel::Internal, _) | (_, ConfidentialityLevel::Internal) => {
                ConfidentialityLevel::Internal
            }
            _ => ConfidentialityLevel::Public,
        };
        Self {
            integrity,
            confidentiality,
        }
    }

    /// Deterministic FIDES taint classification for a UI scene node.
    pub fn classify_node(node: &SceneNode) -> Self {
        let integrity = match node.source.as_deref() {
            Some("taskbar" | "win32" | "uiautomation") => IntegrityLevel::Trusted,
            _ => IntegrityLevel::Untrusted,
        };

        let is_secret = Self::looks_sensitive(node.label.as_deref())
            || Self::looks_sensitive(node.class_name.as_deref());

        let confidentiality = if is_secret {
            ConfidentialityLevel::Secret
        } else if node.node_type == NodeType::InputField
            || node.value.is_some()
            || node.label.is_some()
        {
            ConfidentialityLevel::Internal
        } else {
            ConfidentialityLevel::Public
        };

        Self {
            integrity,
            confidentiality,
        }
    }

    fn looks_sensitive(text: Option<&str>) -> bool {
        let Some(raw) = text else {
            return false;
        };
        let lower = raw.to_ascii_lowercase();
        lower.contains("password")
            || lower.contains("passcode")
            || lower.contains("secret")
            || lower.contains("api key")
            || lower.contains("token")
            || lower.contains("credit card")
            || lower.contains("cvv")
            || lower.contains("ssn")
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SceneNode {
    pub id: u32,
    #[serde(rename = "type")]
    pub node_type: NodeType,
    pub bounds: [i32; 4],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focused: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interactable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hovered: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pressed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub animating: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub velocity: Option<[i16; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motion: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub taint: Option<Taint>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub children: Vec<SceneNode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_hex: Option<String>,
}

impl SceneNode {
    pub fn container(id: u32, bounds: [i32; 4]) -> Self {
        Self {
            id,
            node_type: NodeType::Container,
            bounds,
            label: None,
            value: None,
            focused: None,
            interactable: None,
            disabled: None,
            hovered: None,
            pressed: None,
            animating: None,
            velocity: None,
            motion: None,
            taint: None,
            children: Vec::new(),
            source: None,
            class_name: None,
            phash: None,
            color: None,
            color_hex: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Viewport {
    #[serde(default)]
    pub origin_x: i32,
    #[serde(default)]
    pub origin_y: i32,
    pub width: u32,
    pub height: u32,
    pub scale_factor: f32,
}

impl Viewport {
    pub fn new(width: u32, height: u32, scale_factor: f32) -> Self {
        Self {
            origin_x: 0,
            origin_y: 0,
            width,
            height,
            scale_factor,
        }
    }

    pub fn with_origin(
        origin_x: i32,
        origin_y: i32,
        width: u32,
        height: u32,
        scale_factor: f32,
    ) -> Self {
        Self {
            origin_x,
            origin_y,
            width,
            height,
            scale_factor,
        }
    }
}

impl Default for Viewport {
    fn default() -> Self {
        Self::new(0, 0, 1.0)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SceneGraph {
    pub protocol: String,
    pub seq: u64,
    pub timestamp_us: u64,
    pub viewport: Viewport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_window: Option<String>,
    pub root: SceneNode,
}

impl SceneGraph {
    pub fn new(
        seq: u64,
        timestamp_us: u64,
        viewport: Viewport,
        active_window: Option<String>,
        root: SceneNode,
    ) -> Self {
        Self {
            protocol: PROTOCOL_VERSION.to_string(),
            seq,
            timestamp_us,
            viewport,
            active_window,
            root,
        }
    }
}
