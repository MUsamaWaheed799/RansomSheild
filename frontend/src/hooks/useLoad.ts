import { useCallback, useEffect, useState } from 'react'
import { errorMessage } from '../services/api'

/** Load data on mount (and whenever `deps` change), optionally polling. */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[] = [], pollMs = 0) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  // eslint-disable-next-line react-hooks/exhaustive-deps
  const reload = useCallback(() => {
    fn().then((d) => { setData(d); setError(null) })
      .catch((e) => setError(errorMessage(e)))
      .finally(() => setLoading(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)

  useEffect(() => {
    reload()
    if (!pollMs) return
    const id = window.setInterval(reload, pollMs)
    return () => window.clearInterval(id)
  }, [reload, pollMs])

  return { data, error, loading, reload }
}
