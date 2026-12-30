import { useEffect, useMemo, useRef, useState } from 'react';
import {
  fetchProviderModelCatalog,
  providerModelCacheKey,
  readCachedProviderModelCatalog,
} from '../../infrastructure/ai/cattyProviderModels';
import {
  buildProviderSeedModels,
  mergeComposerModels,
  normalizeProviderModelIds,
  type ComposerPickerModel,
} from '../../infrastructure/ai/composerPicker';
import { PROVIDER_PRESETS, resolveProviderStyle, type ProviderConfig } from '../../infrastructure/ai/types';
import { getFetchBridge } from '../settings/tabs/ai/types';

export interface ProviderModelCatalog {
  models: ComposerPickerModel[];
  fetched: boolean;
  loading: boolean;
  error?: string;
}

interface DiscoveredCatalog {
  cacheKey: string;
  models: ComposerPickerModel[];
  fetched: boolean;
  error?: string;
}

// The visible chat and its picker can mount at the same time.
const pending = new Map<string, ReturnType<typeof fetchProviderModelCatalog>>();

export function useProviderModelCatalog(
  provider: ProviderConfig | undefined,
  enabled: boolean,
  selectedModelId?: string,
  onContextWindow?: (providerId: string, modelId: string, limit: number) => void,
): ProviderModelCatalog {
  const cacheKey = provider && enabled ? providerModelCacheKey(provider) : '';
  const providerRef = useRef(provider);
  providerRef.current = provider;

  // The seed (default model, user-added models, preset list) is read from the
  // provider on every change to those fields, not only when discovery inputs
  // change, so editing the model list in Settings shows up immediately.
  const seedKey = provider && enabled
    ? JSON.stringify([provider.defaultModel ?? '', normalizeProviderModelIds(provider.models), provider.providerId])
    : '';
  const seed = useMemo(
    () => {
      const current = providerRef.current;
      return seedKey && current ? buildProviderSeedModels(current) : [];
    },
    [seedKey],
  );

  const [discovered, setDiscovered] = useState<DiscoveredCatalog>(() => {
    const current = providerRef.current;
    const hit = current && enabled ? readCachedProviderModelCatalog(current) : null;
    return hit ? { cacheKey, models: hit, fetched: true } : { cacheKey, models: [], fetched: false };
  });
  const [loading, setLoading] = useState(() => {
    const current = providerRef.current;
    return Boolean(enabled && current && !readCachedProviderModelCatalog(current));
  });

  useEffect(() => {
    const current = providerRef.current;
    if (!enabled || !current) {
      setDiscovered({ cacheKey, models: [], fetched: false });
      setLoading(false);
      return;
    }

    const hit = readCachedProviderModelCatalog(current);
    if (hit) {
      setDiscovered((prev) => (
        prev.cacheKey === cacheKey && prev.fetched && prev.models === hit
          ? prev
          : { cacheKey, models: hit, fetched: true }
      ));
      setLoading(false);
      return;
    }

    let cancelled = false;
    setDiscovered({ cacheKey, models: [], fetched: false });
    setLoading(true);
    let request = pending.get(cacheKey);
    if (!request) {
      request = fetchProviderModelCatalog(current, getFetchBridge()).finally(() => pending.delete(cacheKey));
      pending.set(cacheKey, request);
    }
    void request.then((next) => {
      if (cancelled) return;
      setDiscovered({ cacheKey, ...next });
      setLoading(false);
    });

    return () => {
      cancelled = true;
    };
  }, [cacheKey, enabled]);

  // Seed first: the user's own models lead, and a cache hit (which holds only
  // the discovered ids) never hides the default or user-added models.
  const models = useMemo(
    () => mergeComposerModels(seed, discovered.cacheKey === cacheKey ? discovered.models : []),
    [seed, discovered.cacheKey, discovered.models, cacheKey],
  );

  useEffect(() => {
    if (!enabled || !provider || !selectedModelId || !onContextWindow
      || discovered.cacheKey !== cacheKey || !discovered.fetched) return;
    const limit = models.find(model => model.id === selectedModelId)?.contextWindow;
    if (limit != null && limit !== provider.modelContextWindows?.[selectedModelId]) {
      onContextWindow(provider.id, selectedModelId, limit);
    }
  }, [enabled, provider, selectedModelId, onContextWindow, cacheKey, discovered.cacheKey, discovered.fetched, models]);

  if (discovered.cacheKey !== cacheKey) {
    return { models: seed, fetched: false, loading: Boolean(cacheKey) };
  }

  return {
    models,
    fetched: discovered.fetched,
    loading,
    error: discovered.error,
  };
}

/** Existing relay configurations may never have opened the model picker. */
export function useActiveRelayContextWindow(
  provider: ProviderConfig | undefined,
  modelId: string,
  onContextWindow: (providerId: string, modelId: string, limit: number) => void,
) {
  const enabled = Boolean(provider?.enabled && provider.apiKey && provider.baseURL && modelId
    && provider.modelContextWindows?.[modelId] == null
    && provider.baseURL.replace(/\/+$/, '') !== PROVIDER_PRESETS[provider.providerId]?.defaultBaseURL
    && resolveProviderStyle(provider) === 'openai');
  useProviderModelCatalog(provider, enabled, modelId, onContextWindow);
}
