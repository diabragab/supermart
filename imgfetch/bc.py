import json,os,time,urllib.request,io
from PIL import Image,ImageDraw,ImageFont
UA={"User-Agent":"bm-catalog-image-fetch/1.0"}
def get(u):
    for i in range(3):
        try: return urllib.request.urlopen(urllib.request.Request(u,headers=UA),timeout=30).read()
        except Exception as e: err=e;time.sleep(3)
    raise err
os.makedirs("out/img",exist_ok=True);cred=[];got=[]
for line in open("barcodes.tsv"):
    pid,bc=line.split()
    try:
        d=json.loads(get(f"https://world.openfoodfacts.org/api/v2/product/{bc}?fields=code,product_name,image_front_url"))
        u=(d.get("product") or {}).get("image_front_url")
        if u:
            im=Image.open(io.BytesIO(get(u))).convert("RGB");w,h=im.size;s=max(w,h)
            bg=Image.new("RGB",(s,s),"white");bg.paste(im,((s-w)//2,(s-h)//2))
            bg.resize((240,240),Image.LANCZOS).save(f"out/img/{pid}.webp","WEBP",quality=72,method=6)
            got.append(pid);cred.append(f"{pid}.webp: {d['product'].get('product_name','')[:60]} | CC BY-SA 3.0 Open Food Facts | https://world.openfoodfacts.org/product/{bc}")
    except Exception as e: print(pid,bc,e)
    time.sleep(0.7)
open("out/credits.txt","w").write("\n".join(cred)+"\n");print("found",len(got),flush=True)
W=110;cols=14
for k in range(0,len(got),140):
    ch=got[k:k+140];rows=(len(ch)+cols-1)//cols;sh=Image.new("RGB",(cols*W,rows*W),"white");dr=ImageDraw.Draw(sh)
    for i,pid in enumerate(ch):
        sh.paste(Image.open(f"out/img/{pid}.webp").resize((W-6,W-20)),((i%cols)*W,(i//cols)*W));dr.text(((i%cols)*W+2,(i//cols)*W+W-17),pid,fill="red")
    sh.save(f"out/sheet_{k//140:02d}.jpg",quality=80)
