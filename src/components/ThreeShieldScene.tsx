import React from 'react';
import {
  DefensePipeline3D,
  type DefensePipeline3DProps,
  type ShieldPosture,
} from './DefensePipeline3D';

export type { ShieldPosture };

export const ThreeShieldScene: React.FC<DefensePipeline3DProps> = (props) => {
  return <DefensePipeline3D {...props} />;
};
