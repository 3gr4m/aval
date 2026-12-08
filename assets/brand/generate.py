# SPDX-License-Identifier: AGPL-3.0-only
# Regenerates the transparent logo and every icon from aval-logo-source.png. Run from the repo root
# with Pillow and numpy installed: python assets/brand/generate.py
import os
from PIL import Image, ImageDraw
import numpy as np
src=Image.open('assets/brand/aval-logo-source.png').convert('RGB')
S=1024
big=src.resize((S,S),Image.LANCZOS)
a=np.asarray(big).astype(np.float64)
bg=np.array([242,245,249],float)
d=np.sqrt(((a-bg)**2).sum(-1))
t0,t1=26.0,90.0
alpha=np.clip((d-t0)/(t1-t0),0,1)
with np.errstate(divide='ignore',invalid='ignore'):
    col=(a-(1-alpha)[...,None]*bg)/alpha[...,None]
col=np.where(alpha[...,None]>0,np.clip(col,0,255),0)
from PIL import ImageFilter
A=Image.fromarray((alpha*255).astype(np.uint8),'L').filter(ImageFilter.MinFilter(7)).filter(ImageFilter.GaussianBlur(1.2))
logo=Image.fromarray(np.dstack([col,np.asarray(A)]).astype(np.uint8),'RGBA')
bbox=logo.getbbox(); print('bbox',bbox)
crop=logo.crop(bbox)
def framed(size, frac):
    c=Image.new('RGBA',(size,size),(0,0,0,0))
    w,h=crop.size; sc=frac*size/max(w,h)
    r=crop.resize((round(w*sc),round(h*sc)),Image.LANCZOS)
    c.alpha_composite(r,((size-r.width)//2,(size-r.height)//2)); return c
framed(1024,0.92).save('assets/brand/aval-logo.png')
for n in (512,256,64,32): framed(n,0.92).save(f'assets/brand/aval-logo-{n}.png')
BG=(242,245,249,255)
def opaque(size, frac):
    o=Image.new('RGBA',(size,size),BG); o.alpha_composite(framed(size,frac)); return o.convert('RGB')
# Native app icons are only written when the private native sources are checked out.
for d,frac in (('apple/Aval',0.76),('apple/AvalWatch',0.62)):
    if os.path.isdir(d): opaque(1024,frac).save(f'{d}/Assets.xcassets/AppIcon.appiconset/AppIcon.png')
for n in (180,192,512): opaque(n,0.76).save(f'src/web/public/icon-{n}.png')
opaque(512,0.60).save('src/web/public/icon-maskable-512.png')
framed(64,0.92).save('src/web/public/favicon-64.png'); framed(32,0.92).save('src/web/public/favicon-32.png')
framed(256,0.92).save('src/web/public/logo.png')
