import { useEffect } from 'react';
import { useAppStore } from '../store/app-store';

export function useDashboardData() {
  const store = useAppStore();
  const initialize = useAppStore((state) => state.initialize);

  useEffect(() => {
    void initialize();
  }, [initialize]);

  useEffect(() => {
    document.documentElement.dataset.theme = store.theme;
  }, [store.theme]);

  return store;
}
