/**
 * AI2PC/3.0 Scene Graph Types
 *
 * Mirrors the canonical Rust wire schema from `ai2pc-protocol`.
 */

export type NodeType =
  | 'CONTAINER'
  | 'BUTTON'
  | 'INPUT_FIELD'
  | 'TEXT'
  | 'IMAGE'
  | 'LIST'
  | 'ICON';

export interface Viewport {
  readonly origin_x?: number;
  readonly origin_y?: number;
  readonly width: number;
  readonly height: number;
  readonly scale_factor: number;
}

/** Bounding rectangle `[x1, y1, x2, y2]` in absolute screen pixels. */
export type Bounds = readonly [number, number, number, number];

export function boundsToRect(bounds: Bounds): {
  x: number;
  y: number;
  width: number;
  height: number;
} {
  return {
    x: bounds[0],
    y: bounds[1],
    width: bounds[2] - bounds[0],
    height: bounds[3] - bounds[1],
  };
}

export function boundsCenter(bounds: Bounds): { x: number; y: number } {
  return {
    x: Math.round((bounds[0] + bounds[2]) / 2),
    y: Math.round((bounds[1] + bounds[3]) / 2),
  };
}

export type IntegrityLevel = 'TRUSTED' | 'UNTRUSTED';
export type ConfidentialityLevel = 'PUBLIC' | 'INTERNAL' | 'SECRET';

/** Information-flow taint metadata (FIDES integrity & confidentiality). */
export interface Taint {
  readonly integrity: IntegrityLevel;
  readonly confidentiality: ConfidentialityLevel;
}

export interface SceneNode {
  readonly id: number;
  readonly type: NodeType;
  readonly bounds: Bounds;
  readonly label?: string;
  readonly value?: string;
  readonly focused?: boolean;
  readonly interactable?: boolean;
  readonly disabled?: boolean;
  readonly hovered?: boolean;
  readonly pressed?: boolean;
  readonly animating?: boolean;
  readonly velocity?: readonly [number, number];
  readonly motion?: number;
  readonly source?: string;
  readonly class_name?: string;
  readonly phash?: string;
  readonly color?: string;
  readonly color_hex?: string;
  readonly taint?: Taint;
  readonly children?: readonly SceneNode[];
}

export interface SceneGraph {
  readonly protocol: string;
  readonly seq: number;
  readonly timestamp_us: number;
  readonly viewport: Viewport;
  readonly active_window?: string;
  readonly root: SceneNode;
}
