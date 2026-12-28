import React, { useEffect, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import type { Incident, IncidentStatus, ScanModule, SeverityLevel } from '../types/aegis.ts';
import { makeSafeId } from '../utils/validation.ts';
import { moduleDisplayName, PageHeading, SeverityLabel } from '../components/UiPrimitives.tsx';

const STATUSES: IncidentStatus[] = ['open', 'investigating', 'contained', 'resolved', 'closed'];

export function IncidentsPage({
  ownerId,
  incidents,
  onCreateIncident,
  onUpdateIncident,
  onDeleteIncident,
}: {
  ownerId: string;
  incidents: Incident[];
  onCreateIncident: (inc: Incident) => Promise<void>;
  onUpdateIncident: (id: string, patch: { status: IncidentStatus; notes: string; assignee: string }) => Promise<void>;
  onDeleteIncident: (id: string) => Promise<void>;
}) {
  const [statusFilter, setStatusFilter] = useState<'all' | IncidentStatus>('all');
  const [selectedId, setSelectedId] = useState<string | null>(incidents[0]?.id ?? null);
  const [showNew, setShowNew] = useState(false);

  const [newTitle, setNewTitle] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newSev, setNewSev] = useState<SeverityLevel>('High');
  const [newMod, setNewMod] = useState<ScanModule>('phishing');

  const filtered = statusFilter === 'all' ? incidents : incidents.filter((i) => i.status === statusFilter);
  const selected = filtered.find((i) => i.id === selectedId) ?? filtered[0] ?? null;

  const [editStatus, setEditStatus] = useState<IncidentStatus>(selected?.status ?? 'open');
  const [editAssignee, setEditAssignee] = useState(selected?.assignee ?? '');
  const [editNotes, setEditNotes] = useState(selected?.notes ?? '');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!selected) return;
    setEditStatus(selected.status);
    setEditAssignee(selected.assignee ?? '');
    setEditNotes(selected.notes ?? '');
  }, [selected?.id]);

  const selectRow = (inc: Incident) => {
    setSelectedId(inc.id);
    setEditStatus(inc.status);
    setEditAssignee(inc.assignee ?? '');
    setEditNotes(inc.notes ?? '');
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    const now = new Date().toISOString();
    const score = newSev === 'Critical' ? 90 : newSev === 'High' ? 72 : newSev === 'Medium' ? 48 : 22;
    const created: Incident = {
      id: makeSafeId('inc'),
      ownerId,
      title: newTitle.trim(),
      description: newDesc.trim() || 'Manually logged security incident for investigation.',
      severity: newSev,
      status: 'open',
      riskScore: score,
      relatedScanIds: [],
      modules: [newMod],
      assignee: 'Unassigned',
      notes: '',
      createdAt: now,
      updatedAt: now,
    };
    await onCreateIncident(created);
    setNewTitle('');
    setNewDesc('');
    setShowNew(false);
    selectRow(created);
  };

  const handleSave = async () => {
    if (!selected) return;
    setSaving(true);
    try {
      await onUpdateIncident(selected.id, { status: editStatus, assignee: editAssignee, notes: editNotes });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-8">
      <PageHeading
        title="Incident management"
        description="Track correlated threats from triage through containment and resolution with immutable audit trail updates."
        actions={
          <button
            type="button"
            onClick={() => setShowNew((v) => !v)}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            New incident
          </button>
        }
      />

      {showNew && (
        <form onSubmit={handleCreate} className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
          <h2 className="text-sm font-semibold text-white">Log manual incident</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="md:col-span-2 space-y-1.5">
              <label htmlFor="inc-title" className="block text-xs text-slate-300">Title</label>
              <input
                id="inc-title"
                required
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="Suspicious credential harvesting attempt"
                className="w-full bg-[#080D1A] border border-slate-800 rounded-lg px-3 py-2 text-sm text-white"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label htmlFor="inc-sev" className="block text-xs text-slate-300">Severity</label>
                <select
                  id="inc-sev"
                  value={newSev}
                  onChange={(e) => setNewSev(e.target.value as SeverityLevel)}
                  className="w-full bg-[#080D1A] border border-slate-800 rounded-lg px-2.5 py-2 text-sm text-white"
                >
                  {['Low', 'Medium', 'High', 'Critical'].map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>
              <div className="space-y-1.5">
                <label htmlFor="inc-mod" className="block text-xs text-slate-300">Primary module</label>
                <select
                  id="inc-mod"
                  value={newMod}
                  onChange={(e) => setNewMod(e.target.value as ScanModule)}
                  className="w-full bg-[#080D1A] border border-slate-800 rounded-lg px-2.5 py-2 text-sm text-white"
                >
                  {(['phishing', 'deepfake', 'audio', 'network'] as ScanModule[]).map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
              </div>
            </div>
          </div>
          <div className="space-y-1.5">
            <label htmlFor="inc-desc" className="block text-xs text-slate-300">Description</label>
            <textarea
              id="inc-desc"
              rows={2}
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              className="w-full bg-[#080D1A] border border-slate-800 rounded-lg px-3 py-2 text-sm text-white"
            />
          </div>
          <div className="flex items-center gap-3">
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg">
              Create incident
            </button>
            <button type="button" onClick={() => setShowNew(false)} className="px-4 py-2 text-xs text-slate-400 hover:text-white">
              Cancel
            </button>
          </div>
        </form>
      )}

      {/* Segmented interactive status filter */}
      <div className="flex items-center gap-1 p-1 bg-[#0F172A] border border-slate-800/80 rounded-lg overflow-x-auto w-fit max-w-full">
        {(['all', ...STATUSES] as const).map((st) => (
          <button
            key={st}
            type="button"
            onClick={() => setStatusFilter(st)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 capitalize ${
              statusFilter === st ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {st}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-6 bg-[#0F172A] border border-slate-800/80 rounded-xl divide-y divide-slate-800/70">
          {filtered.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-400">No incidents match this filter.</div>
          ) : (
            filtered.map((inc) => {
              const active = selected?.id === inc.id;
              return (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => selectRow(inc)}
                  className={`w-full p-5 text-left transition-colors space-y-2 ${
                    active ? 'bg-blue-600/10' : 'hover:bg-slate-800/30'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <SeverityLabel severity={inc.severity} />
                    <span className="text-xs font-mono text-slate-400 capitalize">{inc.status}</span>
                  </div>
                  <div className="text-sm font-medium text-white">{inc.title}</div>
                  <div className="text-xs text-slate-400">
                    {inc.modules.map(moduleDisplayName).join(' · ')} · Risk {inc.riskScore.toFixed(1)}
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="lg:col-span-6 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-5">
          {!selected ? (
            <div className="py-10 text-center text-sm text-slate-400">Select an incident to inspect and update triage state.</div>
          ) : (
            <>
              <div className="flex items-start justify-between gap-4 pb-4 border-b border-slate-800/80">
                <div className="space-y-1">
                  <SeverityLabel severity={selected.severity} />
                  <h3 className="text-lg font-semibold text-white">{selected.title}</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">{selected.description}</p>
                </div>
                <button
                  type="button"
                  aria-label={`Delete incident ${selected.title}`}
                  onClick={() => onDeleteIncident(selected.id)}
                  className="p-2 text-slate-400 hover:text-red-400 rounded-lg shrink-0"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label htmlFor="edit-status" className="block text-xs text-slate-400">Status</label>
                  <select
                    id="edit-status"
                    value={editStatus}
                    onChange={(e) => setEditStatus(e.target.value as IncidentStatus)}
                    className="w-full bg-[#080D1A] border border-slate-800 rounded-lg px-3 py-2 text-sm text-white capitalize"
                  >
                    {STATUSES.map((s) => (
                      <option key={s} value={s}>{s}</option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="edit-assignee" className="block text-xs text-slate-400">Assignee</label>
                  <input
                    id="edit-assignee"
                    value={editAssignee}
                    onChange={(e) => setEditAssignee(e.target.value)}
                    className="w-full bg-[#080D1A] border border-slate-800 rounded-lg px-3 py-2 text-sm text-white"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label htmlFor="edit-notes" className="block text-xs text-slate-400">Investigation notes</label>
                <textarea
                  id="edit-notes"
                  rows={4}
                  value={editNotes}
                  onChange={(e) => setEditNotes(e.target.value)}
                  className="w-full bg-[#080D1A] border border-slate-800 rounded-lg px-3 py-2 text-sm text-white"
                />
              </div>

              <button
                type="button"
                disabled={saving}
                onClick={handleSave}
                className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                {saving ? 'Saving…' : 'Save incident updates'}
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
