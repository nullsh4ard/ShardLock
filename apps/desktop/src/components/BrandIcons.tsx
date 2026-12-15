import React from "react";

interface IconProps {
  size?: number;
  className?: string;
}

/**
 * NullShard brand mark: sharp faceted crystal shards in electric cyan/blue (#0EA5E9 -> #2563EB)
 * on pure pitch-black (#000000) with a subtle ambient outer glow.
 */
export const NullShardLogo: React.FC<IconProps> = ({ size = 32, className = "" }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 64 64"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-label="NullShard"
  >
    <defs>
      <linearGradient id="ns-shard-grad" x1="14" y1="10" x2="50" y2="54" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#0EA5E9" />
        <stop offset="100%" stopColor="#2563EB" />
      </linearGradient>
      <filter id="ns-glow" x="-30%" y="-30%" width="160%" height="160%">
        <feDropShadow dx="0" dy="0" stdDeviation="3.2" floodColor="#0EA5E9" floodOpacity="0.45" />
      </filter>
    </defs>
    <rect width="64" height="64" rx="12" fill="#000000" />
    <g filter="url(#ns-glow)">
      <polygon points="32,10 18,30 32,37 46,30" fill="url(#ns-shard-grad)" />
      <polygon points="32,10 32,37 46,30" fill="#38BDF8" fillOpacity="0.32" />
      <polygon points="18,34 32,41 32,54 16,42" fill="#0EA5E9" />
      <polygon points="46,34 32,41 32,54 48,42" fill="#2563EB" />
      <polygon points="32,21 26,30 32,33 38,30" fill="#000000" />
    </g>
  </svg>
);

/**
 * ShardLock application icon: faceted emerald/cyan crystal padlock (#10B981 -> #06B6D4)
 * on pure pitch-black (#000000).
 */
export const ShardLockLogo: React.FC<IconProps> = ({ size = 36, className = "" }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 64 64"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-label="ShardLock"
  >
    <defs>
      <linearGradient id="sl-shard-grad" x1="16" y1="12" x2="48" y2="54" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#10B981" />
        <stop offset="100%" stopColor="#06B6D4" />
      </linearGradient>
      <filter id="sl-glow" x="-30%" y="-30%" width="160%" height="160%">
        <feDropShadow dx="0" dy="0" stdDeviation="3.2" floodColor="#10B981" floodOpacity="0.45" />
      </filter>
    </defs>
    <rect width="64" height="64" rx="12" fill="#000000" />
    <g filter="url(#sl-glow)">
      {/* Faceted crystal shackle */}
      <polygon
        points="22,28 22,19 32,11 42,19 42,28 37,28 37,21 32,17 27,21 27,28"
        fill="#06B6D4"
      />
      {/* Faceted crystal padlock body */}
      <polygon points="15,28 49,28 52,37 32,54 12,37" fill="url(#sl-shard-grad)" />
      <polygon points="32,28 49,28 52,37 32,54" fill="#34D399" fillOpacity="0.22" />
      {/* Sharp keyhole shard */}
      <polygon points="32,34 36,39 33,47 31,47 28,39" fill="#000000" />
    </g>
  </svg>
);

/**
 * ShardLock Uninstaller icon: sharp amber/crimson faceted crystal shield/shard (#F59E0B -> #EF4444)
 * on pure pitch-black (#000000).
 */
export const ShardLockUninstallerIcon: React.FC<IconProps> = ({ size = 36, className = "" }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 64 64"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-label="ShardLock Uninstaller"
  >
    <defs>
      <linearGradient id="slu-shard-grad" x1="14" y1="12" x2="50" y2="54" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#F59E0B" />
        <stop offset="100%" stopColor="#EF4444" />
      </linearGradient>
      <filter id="slu-glow" x="-30%" y="-30%" width="160%" height="160%">
        <feDropShadow dx="0" dy="0" stdDeviation="3.2" floodColor="#EF4444" floodOpacity="0.45" />
      </filter>
    </defs>
    <rect width="64" height="64" rx="12" fill="#000000" />
    <g filter="url(#slu-glow)">
      <polygon points="32,11 49,20 45,42 32,54 19,42 15,20" fill="url(#slu-shard-grad)" />
      <polygon points="32,11 49,20 45,42 32,54" fill="#FBBF24" fillOpacity="0.2" />
      <polygon points="24,25 28,25 32,30 36,25 40,25 34,33 40,41 36,41 32,36 28,41 24,41 30,33" fill="#000000" />
    </g>
  </svg>
);
