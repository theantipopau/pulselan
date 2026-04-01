import { create } from 'zustand';
import { loadBootstrap, refreshDiscoverySnapshot } from '../services/tauri';
import type { AppBootstrap, DeviceClass, PageId, ThemeMode } from '../types/domain';

interface AppState {
  bootstrap?: AppBootstrap;
  page: PageId;
  theme: ThemeMode;
  searchQuery: string;
  selectedInterfaceIds: string[];
  selectedDeviceType: DeviceClass | 'all';
  showOnlyActive: boolean;
  isLoading: boolean;
  isRefreshing: boolean;
  error?: string;
  initialize: () => Promise<void>;
  refreshDiscovery: () => Promise<void>;
  setPage: (page: PageId) => void;
  setTheme: (theme: ThemeMode) => void;
  setSearchQuery: (query: string) => void;
  toggleInterface: (id: string) => void;
  setSelectedDeviceType: (value: DeviceClass | 'all') => void;
  setShowOnlyActive: (value: boolean) => void;
}

export const useAppStore = create<AppState>()((set: (partial: Partial<AppState>) => void, get: () => AppState) => ({
  page: 'overview',
  theme: 'dark',
  searchQuery: '',
  selectedInterfaceIds: [],
  selectedDeviceType: 'all',
  showOnlyActive: false,
  isLoading: true,
  isRefreshing: false,
  async initialize() {
    if (get().bootstrap) {
      return;
    }

    set({ isLoading: true, error: undefined });

    try {
      const bootstrap = await loadBootstrap();
      set({
        bootstrap,
        isLoading: false,
        selectedInterfaceIds: bootstrap.snapshot.interfaces.map((item) => item.id),
      });
    } catch (error) {
      set({
        isLoading: false,
        error: error instanceof Error ? error.message : 'Failed to initialize PulseLAN.',
      });
    }
  },
  async refreshDiscovery() {
    set({ isRefreshing: true, error: undefined });

    try {
      const bootstrap = await refreshDiscoverySnapshot();
      set({
        bootstrap,
        isRefreshing: false,
        selectedInterfaceIds: bootstrap.snapshot.interfaces.map((item) => item.id),
      });
    } catch (error) {
      set({
        isRefreshing: false,
        error: error instanceof Error ? error.message : 'Failed to refresh discovery.',
      });
    }
  },
  setPage(page: PageId) {
    set({ page });
  },
  setTheme(theme: ThemeMode) {
    set({ theme });
  },
  setSearchQuery(searchQuery: string) {
    set({ searchQuery });
  },
  toggleInterface(id: string) {
    const selectedInterfaceIds = get().selectedInterfaceIds;
    const nextSelection = selectedInterfaceIds.includes(id)
      ? selectedInterfaceIds.filter((item: string) => item !== id)
      : [...selectedInterfaceIds, id];
    set({ selectedInterfaceIds: nextSelection });
  },
  setSelectedDeviceType(selectedDeviceType: DeviceClass | 'all') {
    set({ selectedDeviceType });
  },
  setShowOnlyActive(showOnlyActive: boolean) {
    set({ showOnlyActive });
  },
}));
