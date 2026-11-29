## Распаковка gzip_packed через системный libz.
##
## Telegram кладёт в gzip_packed#3072cfa1 настоящий **gzip**-поток
## (1F 8B …), а не zlib (78 9C …) — uncompress() на нём падает с -3.
## Поэтому используем потоковый inflate с windowBits=47 (auto: zlib|gzip).

type
  ZStream = object
    next_in: ptr byte
    avail_in: cuint
    total_in: culong
    next_out: ptr byte
    avail_out: cuint
    total_out: culong
    msg: cstring
    state: pointer
    zalloc: pointer
    zfree: pointer
    opaque: pointer
    data_type: cint
    adler: culong
    reserved: culong

const
  Z_OK = 0
  Z_STREAM_END = 1
  Z_BUF_ERROR = -5
  Z_NO_FLUSH = 0
  maxOut = 64 * 1024 * 1024

proc zlibVersion(): cstring {.importc: "zlibVersion", cdecl,
                             dynlib: "libz.so.1".}
proc inflateInit2(strm: ptr ZStream; windowBits: cint;
                  version: cstring; streamSize: cint): cint
  {.importc: "inflateInit2_", cdecl, dynlib: "libz.so.1".}
proc inflate(strm: ptr ZStream; flush: cint): cint
  {.importc: "inflate", cdecl, dynlib: "libz.so.1".}
proc inflateEnd(strm: ptr ZStream): cint
  {.importc: "inflateEnd", cdecl, dynlib: "libz.so.1".}

proc inflateZlib*(data: seq[byte]): seq[byte] =
  ## Распаковывает gzip или zlib поток (автоопределение).
  if data.len == 0:
    return @[]
  var src = data
  var zs: ZStream
  zs.next_in = addr src[0]
  zs.avail_in = cuint(src.len)
  # 47 = 32 (auto zlib/gzip) + 15 (max windowBits)
  let initRc = inflateInit2(addr zs, 47, zlibVersion(), cint(sizeof(ZStream)))
  if initRc != Z_OK:
    raise newException(ValueError, "zlib: inflateInit2 (" & $initRc & ")")
  defer: discard inflateEnd(addr zs)

  var outBuf = newSeq[byte](max(64 * 1024, data.len * 8))
  var acc: seq[byte] = @[]
  while true:
    zs.next_out = addr outBuf[0]
    zs.avail_out = cuint(outBuf.len)
    let rc = inflate(addr zs, Z_NO_FLUSH)
    let produced = outBuf.len - int(zs.avail_out)
    if produced > 0:
      acc.add outBuf[0 ..< produced]
    if rc == Z_STREAM_END:
      return acc
    if rc == Z_OK:
      # буфер заполнен — растим и продолжаем
      if outBuf.len >= maxOut:
        raise newException(ValueError, "zlib: распакованный блок слишком велик")
      outBuf.setLen(min(maxOut, outBuf.len * 2))
      continue
    if rc == Z_BUF_ERROR:
      # нет прогресса: данных не хватает (обрезанный поток)
      if zs.avail_in == 0:
        return acc
      raise newException(ValueError, "zlib: Z_BUF_ERROR")
    raise newException(ValueError, "zlib: ошибка распаковки (" & $rc & ")")

when isMainModule:
  # самотест: реальные потоки из python3 zlib.compress/gzip.compress
  let z = @[0x78'u8, 0x9c'u8, 0xcb'u8, 0xc8'u8, 0x04'u8, 0x00'u8, 0x01'u8,
            0x3b'u8, 0x00'u8, 0xd2'u8]
  doAssert inflateZlib(z) == @['h'.byte, 'i'.byte]
  let g = @[0x1f'u8, 0x8b'u8, 0x08'u8, 0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,
            0x00'u8, 0x02'u8, 0xff'u8, 0xcb'u8, 0xc8'u8, 0x04'u8, 0x00'u8,
            0xac'u8, 0x2a'u8, 0x93'u8, 0xd8'u8, 0x02'u8, 0x00'u8, 0x00'u8,
            0x00'u8]
  doAssert inflateZlib(g) == @['h'.byte, 'i'.byte]
  echo "inflate ok"