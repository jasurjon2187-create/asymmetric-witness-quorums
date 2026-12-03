"""Export matching editable draw.io and SVG sources for the three protocol figures."""
import argparse
from pathlib import Path
from xml.etree import ElementTree as ET
from html import escape

INK="#223245"
SUB="#435669"
GRAY="#758698"
RULE="#BCC9D4"
BLUE="#176394"
ORANGE="#A64F1B"
BLUE_BG="#EAF4FA"
ORANGE_BG="#FCF1E7"
W=1000

class Diagram:
    def __init__(self,title,h):
        self.title=title
        self.doc=ET.Element("mxfile",host="app.diagrams.net",compressed="false")
        page=ET.SubElement(self.doc,"diagram",id="figure",name=title)
        m=ET.SubElement(page,"mxGraphModel",grid="1",gridSize="10",page="1",pageWidth=str(W),pageHeight=str(h),math="0")
        self.cells=ET.SubElement(m,"root")
        ET.SubElement(self.cells,"mxCell",id="0")
        ET.SubElement(self.cells,"mxCell",id="1",parent="0")
        self.svg=[f'<svg xmlns="http://www.w3.org/2000/svg" width="160mm" height="{160*h/W:.3f}mm" viewBox="0 0 {W} {h}" role="img"><title>{escape(title)}</title><rect width="100%" height="100%" fill="white"/>']
        self.boxes={}
        self.index=0
    def node(self,key,x,y,w,h,style,value=""):
        c=ET.SubElement(self.cells,"mxCell",id=key,parent="1",vertex="1",style=style,value=value)
        ET.SubElement(c,"mxGeometry",x=str(x),y=str(y),width=str(w),height=str(h),**{"as":"geometry"})
        self.boxes[key]=(x,y,w,h)
    def text(self,key,x,y,w,h,lines,size=19,color=INK,bold=False,left=False):
        self.block(key,x,y,w,h,lines,size=size,color=color,bold=bold,left=left)
    def block(self,key,x,y,w,h,lines,fill=None,border=None,size=19,color=INK,bold=False,left=False,dashed=False):
        lines=[lines] if isinstance(lines,str) else lines
        font_sizes=[size]+[size-1]*(len(lines)-1)
        value="".join(f'<div style="font-size:{s}px;font-weight:{700 if (i==0 and bold) else 400};color:{color}">{escape(t)}</div>'
                      for i,(t,s) in enumerate(zip(lines,font_sizes)))
        style=f'html=1;whiteSpace=wrap;verticalAlign=middle;align={"left" if left else "center"};fontFamily=Arial;fillColor={fill or "none"};strokeColor={border or "none"};rounded=1;arcSize=10;strokeWidth=1.7;'
        if dashed:style+="dashed=1;"
        self.node(key,x,y,w,h,style,value)
        if fill or border:
            dash=' stroke-dasharray="7 5"' if dashed else ''
            self.svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill or "none"}" stroke="{border or "none"}" stroke-width="1.7"{dash}/>')
        for i,(t,s) in enumerate(zip(lines,font_sizes)):
            pos=y+h/2+(i-(len(lines)-1)/2)*22+0.32*s
            self.svg.append(f'<text x="{x+4 if left else x+w/2}" y="{pos}" text-anchor="{"start" if left else "middle"}" fill="{color}" font-family="Arial,sans-serif" font-size="{s}" font-weight="{700 if (i==0 and bold) else 400}">{escape(t)}</text>')
    def line(self,points,color,arrow=False,source=None,target=None,exit_at=None,enter_at=None,dash=False,lw=2):
        self.index+=1
        attrs={"id":f"edge{self.index}","parent":"1","edge":"1"}
        style=f'edgeStyle=none;rounded=0;endArrow={"block" if arrow else "none"};endFill=1;strokeWidth={lw};strokeColor={color};'
        if dash:style+="dashed=1;"
        if source:
            attrs["source"]=source
            style+=f'exitX={exit_at[0]};exitY={exit_at[1]};'
        if target:
            attrs["target"]=target
            style+=f'entryX={enter_at[0]};entryY={enter_at[1]};'
        edge=ET.SubElement(self.cells,"mxCell",style=style,**attrs)
        geo=ET.SubElement(edge,"mxGeometry",relative="1",**{"as":"geometry"})
        if not source: ET.SubElement(geo,"mxPoint",x=str(points[0][0]),y=str(points[0][1]),**{"as":"sourcePoint"})
        if not target: ET.SubElement(geo,"mxPoint",x=str(points[-1][0]),y=str(points[-1][1]),**{"as":"targetPoint"})
        if len(points)>2:
            arr=ET.SubElement(geo,"Array",**{"as":"points"})
            for x,y in points[1:-1]: ET.SubElement(arr,"mxPoint",x=str(x),y=str(y))
        marker=""
        if arrow:
            mid=f"arr{self.index}"
            self.svg.append(f'<defs><marker id="{mid}" markerWidth="6.6" markerHeight="5.6" refX="6.3" refY="2.8" orient="auto"><path d="M 0 0 L 6.3 2.8 L 0 5.6 Z" fill="{color}"/></marker></defs>')
            marker=f' marker-end="url(#{mid})"'
        dashed=' stroke-dasharray="7 5"' if dash else ''
        coords=" ".join(f"{x},{y}" for x,y in points)
        self.svg.append(f'<polyline points="{coords}" fill="none" stroke="{color}" stroke-width="{lw}" stroke-linejoin="round"{marker}{dashed}/>')
    def link(self,source,target,color,exit_at=(1,.5),enter_at=(0,.5),bends=()):
        def point(key,anchor):
            x,y,w,h=self.boxes[key]
            return x+w*anchor[0], y+h*anchor[1]
        self.line([point(source,exit_at),*bends,point(target,enter_at)],color,True,source,target,exit_at,enter_at)
    def save(self,out,name):
        ET.indent(self.doc)
        ET.ElementTree(self.doc).write(out/f"{name}.drawio",encoding="utf-8",xml_declaration=True)
        (out/f"{name}.svg").write_text("".join(self.svg)+"</svg>",encoding="utf-8")

def authorization(out):
    d=Diagram("Authorization paths and certificate evidence",365)
    d.block("region",239,55,505,249,[],fill="#F7F9FB",border=RULE,dashed=True)
    for key,x,w,label in [("principals",10,197,"Principal signatures"),("committee",239,505,"Witness committee   ·   n = 3f + 1"),("evidence",779,211,"Certificate evidence")]:
        d.text(key,x,7,w,42,label,size=21,bold=True)
    for ident,x,y,w,h,lines,bg,c in [
        ("execute",11,70,195,92,["Execution request","Payer signs APPROVE","Bank signs COMMIT"],BLUE_BG,BLUE),
        ("prepare",264,70,181,92,["PREPARE","Provisional vote","in the current view"],"white",BLUE),
        ("final",529,70,189,92,["FINAL","Terminal vote","for execution"],BLUE_BG,BLUE),
        ("execution_evidence",777,70,211,92,["Execution certificate","PREPARE certificate","and q FINAL votes"],BLUE_BG,BLUE),
        ("withdraw",11,207,195,83,["Withdrawal request","Payer signs REVOKE"],ORANGE_BG,ORANGE),
        ("fence",529,207,189,83,["FENCE","Terminal vote","for withdrawal"],ORANGE_BG,ORANGE),
        ("withdrawal_evidence",777,207,211,83,["Withdrawal certificate","q FENCE votes"],ORANGE_BG,ORANGE)]:
        d.block(ident,x,y,w,h,lines,bg,c,bold=True,size=19)
    for start,end,c in [("execute","prepare",BLUE),("prepare","final",BLUE),("final","execution_evidence",BLUE),("withdraw","fence",ORANGE),("fence","withdrawal_evidence",ORANGE)]:
        d.link(start,end,c)
    d.text("qc",766,166,230,36,"q = 2f + 1 distinct witnesses",size=16,bold=True)
    d.text("exclusion",246,165,486,40,"An honest witness with intact storage signs at most one outcome.",size=16,color=SUB)
    d.text("write",25,318,950,38,"Compute signature  →  commit vote and signature  →  send reply",size=22,bold=True)
    d.save(out,"Figure_01_authorization_paths")

def witness(out):
    d=Diagram("Local voting states of an honest witness",352)
    d.block("initial",17,111,160,69,["No vote"],"#F4F7FA",RULE,bold=True,size=21)
    d.block("prepared",318,111,211,69,["PREPARE stored","Provisional state"],"white",BLUE,bold=True,size=21)
    d.block("finalized",744,51,240,84,["FINAL stored","Refuse FENCE"],BLUE_BG,BLUE,bold=True,size=21)
    d.block("fenced",744,222,240,96,["FENCE stored","Refuse PREPARE","and FINAL"],ORANGE_BG,ORANGE,bold=True,size=21)
    d.text("durable",735,7,258,37,"Durable terminal states",size=20,bold=True)
    d.link("initial","prepared",BLUE)
    d.text("approval",175,82,144,55,["Payer approval","and bank request"],size=16,color=SUB)
    d.link("prepared","finalized",BLUE,exit_at=(1,.28),bends=[(581,130.32),(640,93)])
    d.text("requirements",515,18,214,62,["Own matching PREPARE","and same-view","PREPARE certificate"],size=17,color=SUB)
    d.link("prepared","fenced",ORANGE,exit_at=(1,.74),enter_at=(0,.34),bends=[(582,162.06),(664,254.64)])
    d.text("from_prepared",645,166,97,30,"Valid REVOKE",size=17,color=SUB)
    d.link("initial","fenced",ORANGE,exit_at=(.5,1),enter_at=(0,.75),bends=[(97,294),(630,294)])
    d.text("from_initial",235,257,143,31,"Valid REVOKE",size=17,color=SUB)
    d.text("retry",13,310,716,36,"A matching terminal retry returns the stored signature.",size=18,color=SUB)
    d.save(out,"Figure_02_witness_states")

def schedule(out):
    d=Diagram("Independent and sequenced delivery",563)
    d.text("setup",12,5,976,49,["Four honest witnesses have already prepared the execution request.","The PREPARE certificate exists. Each terminal certificate requires 3 votes."],size=19,color=SUB)
    d.line([(500,64),(500,463)],RULE,lw=1)
    for shift,heading in [(0,"(a) Independent delivery"),(501,"(b) Sequenced delivery")]:
        d.text(f"head{shift}",shift+9,64,482,39,heading,size=22,bold=True)
        lanes=[47,144,210,276,342,450] if shift==0 else [48,136,226,315,406]
        labels=["Bank","W1","W2","W3","W4","Payer"] if shift==0 else ["Sequencer","W1","W2","W3","W4"]
        for x,lab in zip(lanes,labels):
            d.text(f"lane{shift}{lab}",shift+x-40,110,80,28,lab,size=17,bold=True)
            d.line([(shift+x,144),(shift+x,420)],RULE,dash=True,lw=1.2)
        d.line([(shift+10,196),(shift+10,388)],GRAY,arrow=True,lw=1.4)
        d.text(f"time{shift}",shift+7,393,64,25,"Time",size=14,color=SUB,left=True)
        if shift==0:
            entries=[(47,168,[174,193,316,341], BLUE,"FINAL",0),
                     (450,227,[381,359,248,241],ORANGE,"FENCE",1)]
        else:
            entries=[(48,167,[193,206,249,258],BLUE,"FINAL",0),
                     (48,291,[310,343,354,400],ORANGE,"FENCE",1)]
        for start,y,ends,color,kind,num in entries:
            if shift==0 and num==1:
                d.text(f"label{shift}{num}",shift+start-55,y-27,82,25,kind,size=16,color=color,bold=True)
            else:
                d.text(f"label{shift}{num}",shift+start+9,y-27,85,25,kind,size=16,color=color,bold=True,left=True)
            for i,(target,end) in enumerate(zip(lanes[1:5],ends)):
                d.line([(shift+start,y),(shift+target,end)],color,arrow=True,lw=1.9)
                accepted=(num==0 and (shift!=0 or i<2)) or (num==1 and shift==0 and i>=2)
                d.block(f"vote{shift}{num}{i}",shift+target-11,end+1,22,22,"+" if accepted else "×",
                        "white",color,size=19,color=color,bold=True)
        result=["2 FINAL and 2 FENCE votes","Permanent stall"] if shift==0 else ["4 FINAL votes and 0 FENCE votes","Execution certificate"]
        d.block(f"result{shift}",shift+22,429,455,77,result,
                "#F4F7FA" if shift==0 else BLUE_BG,RULE if shift==0 else BLUE,size=20,bold=True)
    d.text("key",14,516,972,40,"+  vote signed     ×  request refused",size=19,color=SUB)
    d.save(out,"Figure_04_delivery_and_stall")

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out",type=Path)
    args=parser.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    for draw in (authorization,witness,schedule):draw(args.out)
