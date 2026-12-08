import React, { useEffect, useState } from 'react';
import {
  RefreshCw,
  KeyRound,
  Copy,
  Check,
  Wifi,
  WifiOff,
  Trash2,
  X,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import type { AgentGroup, EndpointAgent, EnrollmentToken } from '../types';

interface Props {
  refreshSignal: number;
  onToast: (msg: string) => void;
}

export const AgentsPage: React.FC<Props> = ({ refreshSignal, onToast }) => {
  const [agents, setAgents] = useState<EndpointAgent[]>([]);
  const [latestVer, setLatestVer] = useState(0);
  const [groups, setGroups] = useState<AgentGroup[]>([]);
  const [tokens, setTokens] = useState<EnrollmentToken[]>([]);
  const [showDeployModal, setShowDeployModal] = useState(false);
  const [newTokenLabel, setNewTokenLabel] = useState('部门 POC 测试令牌');
  const [newTokenGroupId, setNewTokenGroupId] = useState('');
  const [copiedId, setCopiedId] = useState('');

  const load = async () => {
    const [aRes, gRes, tRes] = await Promise.all([
      apiRequest<{ latest_policy_version: number; items: EndpointAgent[] }>('/api/v1/agents'),
      apiRequest<AgentGroup[]>('/api/v1/agents/groups'),
      apiRequest<EnrollmentToken[]>('/api/v1/agents/tokens'),
    ]);
    setAgents(aRes.items);
    setLatestVer(aRes.latest_policy_version);
    setGroups(gRes);
    setTokens(tRes);
  };

  useEffect(() => {
    load();
  }, [refreshSignal]);

  const forceSync = async (ag: EndpointAgent) => {
    const res = await apiRequest<{ pushed_via_ws: boolean; version: number }>(
      `/api/v1/agents/${ag.id}/force-sync`,
      { method: 'POST' },
    );
    onToast(
      res.pushed_via_ws
        ? `已通过 WebSocket 向 ${ag.hostname} 实时推送策略包 v${res.version}`
        : `${ag.hostname} 当前未建立实时连接，将在下次心跳自动拉取 v${res.version}`,
    );
    await load();
  };

  const assignGroup = async (agentId: string, groupIdStr: string) => {
    await apiRequest(`/api/v1/agents/${agentId}/group`, {
      method: 'PUT',
      body: JSON.stringify({ group_id: groupIdStr ? Number(groupIdStr) : null }),
    });
    onToast('终端分组已更新并触发策略重下发');
    await load();
  };

  const removeAgent = async (ag: EndpointAgent) => {
    if (!window.confirm(`确认移除终端 ${ag.hostname}？`)) return;
    await apiRequest(`/api/v1/agents/${ag.id}`, { method: 'DELETE' });
    onToast(`已移除终端 ${ag.hostname}`);
    await load();
  };

  const createToken = async (e: React.FormEvent) => {
    e.preventDefault();
    await apiRequest('/api/v1/agents/tokens', {
      method: 'POST',
      body: JSON.stringify({
        label: newTokenLabel,
        group_id: newTokenGroupId ? Number(newTokenGroupId) : null,
        expires_days: 30,
      }),
    });
    onToast('新的终端接入令牌已生成');
    await load();
  };

  const copyCommand = (tok: string) => {
    const serverOrigin = window.location.origin;
    const cmd = `python -m agent.main --server ${serverOrigin} --token ${tok} --watch-dir ./data/poc_outbound --usb-dir ./data/poc_usb`;
    navigator.clipboard?.writeText(cmd);
    setCopiedId(tok);
    onToast('已复制一键终端启动命令');
    setTimeout(() => setCopiedId(''), 2000);
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 18, fontWeight: 700 }}>终端资产与策略同步监控</h2>
          <div style={{ fontSize: 12.5, color: '#64748b', marginTop: 2 }}>
            实时追踪所有已纳管终端的心跳健康、WebSocket 推送通道与策略版本对齐状态（目标版本 v{latestVer}）
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn btn-secondary" onClick={load}>
            <RefreshCw size={14} /> 刷新状态
          </button>
          <button className="btn btn-primary" onClick={() => setShowDeployModal(true)}>
            <KeyRound size={14} /> 接入新终端 / 安装令牌
          </button>
        </div>
      </div>

      <div className="card">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>终端主机名 / ID</th>
                <th>在线状态</th>
                <th>所属分组 / 部门</th>
                <th>系统与 IP</th>
                <th>策略版本对齐</th>
                <th>活跃拦截通道</th>
                <th>最近心跳</th>
                <th style={{ textAlign: 'right' }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {agents.length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ textAlign: 'center', padding: 36, color: '#64748b' }}>
                    当前尚无已接入的真实终端 Agent。点击右上角「接入新终端 / 安装令牌」获取一键启动命令即可在 10 秒内纳管终端。
                  </td>
                </tr>
              ) : (
                agents.map((ag) => (
                  <tr key={ag.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{ag.hostname}</div>
                      <div className="mono" style={{ fontSize: 11.5, color: '#64748b' }}>
                        {ag.id} · {ag.user_account || 'unknown'}
                      </div>
                    </td>
                    <td>
                      {ag.status === 'ONLINE' ? (
                        <span className="badge badge-success">
                          <Wifi size={12} /> 在线 {ag.ws_connected ? '(WS实时)' : '(心跳)'}
                        </span>
                      ) : (
                        <span className="badge badge-neutral">
                          <WifiOff size={12} /> 离线（断网自治）
                        </span>
                      )}
                    </td>
                    <td>
                      <select
                        className="select"
                        style={{ padding: '4px 8px', fontSize: 12.5, width: 150 }}
                        value={ag.group_id ?? ''}
                        onChange={(e) => assignGroup(ag.id, e.target.value)}
                      >
                        <option value="">未分组</option>
                        {groups.map((g) => (
                          <option key={g.id} value={g.id}>{g.name}</option>
                        ))}
                      </select>
                    </td>
                    <td>
                      <div>{ag.os_type} {ag.os_version?.slice(0, 18)}</div>
                      <div className="mono" style={{ fontSize: 11.5, color: '#64748b' }}>{ag.ip_address}</div>
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span className="mono" style={{ fontWeight: 700 }}>
                          v{ag.current_policy_version} / v{ag.target_policy_version}
                        </span>
                        <span
                          className={`badge ${
                            ag.sync_status === 'SYNCED'
                              ? 'badge-success'
                              : ag.sync_status === 'ERROR'
                              ? 'badge-danger'
                              : 'badge-warning'
                          }`}
                        >
                          {ag.sync_status === 'SYNCED'
                            ? '已同步'
                            : ag.sync_status === 'ERROR'
                            ? '验签异常'
                            : '待同步'}
                        </span>
                      </div>
                    </td>
                    <td style={{ maxWidth: 220 }}>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                        {Object.keys(ag.channels_status || {}).length > 0 ? (
                          Object.entries(ag.channels_status).map(([k, v]) => (
                            <span
                              key={k}
                              className="badge badge-info"
                              style={{ fontSize: 11, whiteSpace: 'normal', wordBreak: 'break-all' }}
                            >
                              {k}: {v}
                            </span>
                          ))
                        ) : (
                          <span style={{ fontSize: 12, color: '#94a3b8' }}>默认受控</span>
                        )}
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {ag.last_heartbeat_at?.replace('T', ' ').slice(0, 19)}
                    </td>
                    <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <button className="btn btn-secondary btn-sm" onClick={() => forceSync(ag)} style={{ marginRight: 6 }}>
                        强制下发
                      </button>
                      <button className="btn btn-ghost btn-sm" onClick={() => removeAgent(ag)} title="移除终端">
                        <Trash2 size={14} color="#dc2626" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Deploy / Enrollment Token Modal */}
      {showDeployModal && (
        <div className="modal-backdrop">
          <div className="modal-panel" style={{ maxWidth: 740 }}>
            <div className="modal-header">
              <h3 className="card-title">终端准入安装令牌与一键部署命令</h3>
              <button className="btn btn-ghost btn-sm" onClick={() => setShowDeployModal(false)}><X size={16} /></button>
            </div>
            <div className="modal-body">
              <form onSubmit={createToken} style={{ display: 'flex', gap: 8, marginBottom: 18 }}>
                <input
                  className="input"
                  style={{ flex: 2 }}
                  value={newTokenLabel}
                  onChange={(e) => setNewTokenLabel(e.target.value)}
                  placeholder="令牌备注（如：财务部测试机）"
                  required
                />
                <select
                  className="select"
                  style={{ flex: 1 }}
                  value={newTokenGroupId}
                  onChange={(e) => setNewTokenGroupId(e.target.value)}
                >
                  <option value="">默认终端组</option>
                  {groups.map((g) => (
                    <option key={g.id} value={g.id}>{g.name}</option>
                  ))}
                </select>
                <button type="submit" className="btn btn-primary">生成令牌</button>
              </form>

              <table className="data-table">
                <thead>
                  <tr>
                    <th>备注 / 绑定分组</th>
                    <th>Enrollment Token</th>
                    <th>已接入次数</th>
                    <th>一键启动命令</th>
                  </tr>
                </thead>
                <tbody>
                  {tokens.map((t) => (
                    <tr key={t.id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{t.label}</div>
                        <div style={{ fontSize: 11.5, color: '#64748b' }}>{t.group_name}</div>
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>{t.token}</td>
                      <td className="tabular">{t.usage_count}</td>
                      <td>
                        <button className="btn btn-secondary btn-sm" onClick={() => copyCommand(t.token)}>
                          {copiedId === t.token ? <Check size={13} color="#059669" /> : <Copy size={13} />}
                          {copiedId === t.token ? '已复制' : '复制启动命令'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
