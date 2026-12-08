import React from 'react';

const ACTION_MAP: Record<string, { label: string; cls: string }> = {
  BLOCK: { label: '强阻断 BLOCK', cls: 'badge-danger' },
  QUARANTINE: { label: '隔离 QUARANTINE', cls: 'badge-danger' },
  MASK: { label: '自动脱敏 MASK', cls: 'badge-warning' },
  WARN: { label: '警示放行 WARN', cls: 'badge-info' },
  AUDIT: { label: '仅审计 AUDIT', cls: 'badge-neutral' },
  ALLOW: { label: '放行 ALLOW', cls: 'badge-success' },
};

const SEV_MAP: Record<string, { label: string; cls: string }> = {
  CRITICAL: { label: '极高危', cls: 'badge-danger' },
  HIGH: { label: '高危', cls: 'badge-warning' },
  MEDIUM: { label: '中危', cls: 'badge-info' },
  LOW: { label: '低危', cls: 'badge-neutral' },
};

const CHANNEL_LABELS: Record<string, string> = {
  CLIPBOARD: '剪贴板',
  FILE_TRANSFER: '文件外发',
  USB_STORAGE: 'U盘/移动存储',
  WEB_UPLOAD: '浏览器上传',
  IM_CHAT: '即时通讯 IM',
};

const STATUS_MAP: Record<string, { label: string; cls: string }> = {
  OPEN: { label: '待处置', cls: 'badge-danger' },
  INVESTIGATING: { label: '调查中', cls: 'badge-warning' },
  CONFIRMED: { label: '已确认违规', cls: 'badge-info' },
  FALSE_POSITIVE: { label: '已标误报', cls: 'badge-neutral' },
  APPROVED: { label: '核准放行', cls: 'badge-success' },
};

const LEVEL_MAP: Record<string, { label: string; cls: string }> = {
  L4: { label: 'L4 核心/极敏', cls: 'badge-danger' },
  L3: { label: 'L3 重要/高敏', cls: 'badge-warning' },
  L2: { label: 'L2 一般敏感', cls: 'badge-info' },
  L1: { label: 'L1 内部低敏', cls: 'badge-neutral' },
};

export const ActionBadge: React.FC<{ action: string }> = ({ action }) => {
  const item = ACTION_MAP[action?.toUpperCase()] || { label: action, cls: 'badge-neutral' };
  return <span className={`badge ${item.cls}`}>{item.label}</span>;
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const item = SEV_MAP[severity?.toUpperCase()] || { label: severity, cls: 'badge-neutral' };
  return <span className={`badge ${item.cls}`}>{item.label}</span>;
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const item = STATUS_MAP[status?.toUpperCase()] || { label: status, cls: 'badge-neutral' };
  return <span className={`badge ${item.cls}`}>{item.label}</span>;
};

export const LevelBadge: React.FC<{ level: string }> = ({ level }) => {
  const item = LEVEL_MAP[level?.toUpperCase()] || { label: level, cls: 'badge-neutral' };
  return <span className={`badge ${item.cls}`}>{item.label}</span>;
};

export const ChannelTag: React.FC<{ channel: string }> = ({ channel }) => (
  <span className="badge badge-neutral">{CHANNEL_LABELS[channel?.toUpperCase()] || channel}</span>
);
