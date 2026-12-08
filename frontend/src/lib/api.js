async function request(path, { body, ...options } = {}) {
  let response
  try {
    response = await fetch(`/api${path}`, {
      ...options,
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    })
  } catch (error) {
    if (error.name === 'AbortError') throw error
    throw new Error('Cannot reach the AutoPen backend. Is it still running?')
  }
  if (!response.ok) {
    const data = await response.json().catch(() => ({}))
    throw new Error(typeof data.detail === 'string' ? data.detail : `Request failed (${response.status}).`)
  }
  return response
}

export async function get(path) {
  return (await request(path)).json()
}

export async function post(path, body) {
  return (await request(path, { method: 'POST', body })).json()
}

export async function put(path, body) {
  return (await request(path, { method: 'PUT', body })).json()
}

export async function del(path) {
  await request(path, { method: 'DELETE' })
}

/** POST, then call onEvent for each JSON line as it arrives. */
export async function postStream(path, body, onEvent, signal) {
  const response = await request(path, { method: 'POST', body, signal })
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader()
  let buffer = ''
  for (;;) {
    const { done, value } = await reader.read()
    if (done) return
    buffer += value
    const lines = buffer.split('\n')
    buffer = lines.pop()
    lines.filter(Boolean).forEach((line) => onEvent(JSON.parse(line)))
  }
}
