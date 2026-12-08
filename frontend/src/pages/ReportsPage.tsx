import React, { useEffect, useState } from 'react';
import { FileDown, Printer, FileSpreadsheet, ShieldCheck } from 'lucide-react';
import { apiDownloadText, apiRequest } from '../api/client';

interface ReportSummary {
  generated_at: string;
  period_days: number;
  latest_policy_version: number;
  total_agents: number;
  online_agents: number;
  synced_agents: number;
  sync_rate: number;
  enabled_policies: number;
  enabled_rules: number;
  total_incidents: number;
  blocked_incidents: number;
  masked_incidents: number;
  top_entities: Array<{ name: string; count: number }>;
  by_department: Record<string, number>;
  recommendations: string[];
}

interface Props {
  onToast: (msg: string) => void;
}

export const ReportsPage: React.FC<Props> = ({ onToast }) => {
  const [days, setDays] = useState(30);
  const [summary, setSummary] = useState<ReportSummary | null>(null);

  const load = async () => {
    const res = await apiRequest<ReportSummary>(`/api/v1/reports/summary?days=${days}`);
    setSummary(res);
  };

  useEffect(() => {
    load();
  }, [days]);

  const openHtmlReport = async () => {
    const html = await apiDownloadText(`/api/v1/reports/html?days=${days}`);
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    window.open(url, '_blank');
    onToast('已生成可打印的 POC 与合规评估报告（可在浏览器直接另存为 PDF）');
  };

  const downloadCsv = async () => {
    const csv = await apiDownloadText(`/api/v1/reports/csv?days=${days}`);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `dlp_audit_incidents_${days}d.csv`;
    a.click();
    URL.revokeObjectURL(url);
    onToast('已导出 Excel 兼容 CSV 审计明细');
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16, flexWrap: 'wrap', gap: 12 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 18, fontWeight: 700 }}>合规评估与 POC 验收报告中心</h2>
          <div style={{ fontSize: 12.5, color: '#64748b', marginTop: 2 }}>
            一键汇总终端覆盖率、策略同步状态、敏感外泄风险分布与国内合规整改建议，直接用于客户 POC 交付验收
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <select className="select" style={{ width: 130 }} value={days} onChange={(e) => setDays(Number(e.target.value))}>
            <option value={7}>近 7 天</option>
            <option value={30}>近 30 天</option>
            <option value={90}>近 90 天</option>
          </select>
          <button className="btn btn-secondary" onClick={downloadCsv}>
            <FileSpreadsheet size={14} /> 导出 CSV 明细
          </button>
          <button className="btn btn-primary" onClick={openHtmlReport}>
            <Printer size={14} /> 生成可打印 HTML / PDF 报告
          </button>
        </div>
      </div>

      {summary && (
        <div className="card">
          <div className="card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <ShieldCheck size={18} color="#0284c7" />
              <h3 className="card-title">评估报告实时预览（统计周期：近 {summary.period_days} 天）</h3>
            </div>
            <span style={{ fontSize: 12, color: '#64748b' }}>策略版本 v{summary.latest_policy_version}</span>
          </div>
          <div className="card-body">
            <div className="kpi-grid">
              <div className="kpi-card">
                <div className="kpi-label">纳管终端 / 在线</div>
                <div className="kpi-value tabular">{summary.total_agents} / {summary.online_agents}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">策略同步一致率</div>
                <div className="kpi-value tabular">{summary.sync_rate}%</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">强阻断与隔离次数</div>
                <div className="kpi-value tabular" style={{ color: '#dc2626' }}>{summary.blocked_incidents}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">自动脱敏次数</div>
                <div className="kpi-value tabular" style={{ color: '#d97706' }}>{summary.masked_incidents}</div>
              </div>
            </div>

            <div className="banner banner-info" style={{ flexDirection: 'column', alignItems: 'flex-start' }}>
              <strong>合规整改与安全运营建议</strong>
              <ul style={{ margin: '6px 0 0 18px', padding: 0 }}>
                {summary.recommendations.map((rec, idx) => (
                  <li key={idx} style={{ marginBottom: 4 }}>{rec}</li>
                ))}
              </ul>
            </div>

            <div className="grid-2">
              <div>
                <h4 style={{ margin: '0 0 10px' }}>高危敏感实体命中 Top 10</h4>
                <table className="data-table">
                  <thead><tr><th>敏感类型</th><th>累计命中条数</th></tr></thead>
                  <tbody>
                    {summary.top_entities.map((e) => (
                      <tr key={e.name}><td>{e.name}</td><td className="tabular">{e.count}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div>
                <h4 style={{ margin: '0 0 10px' }}>部门风险事件分布</h4>
                <table className="data-table">
                  <thead><tr><th>组织部门</th><th>触发事件数</th></tr></thead>
                  <tbody>
                    {Object.entries(summary.by_department).map(([dept, cnt]) => (
                      <tr key={dept}><td>{dept}</td><td className="tabular">{cnt}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div style={{ marginTop: 20, textAlign: 'right' }}>
              <button className="btn btn-primary" onClick={openHtmlReport}>
                <FileDown size={14} /> 预览并导出完整正式报告
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
