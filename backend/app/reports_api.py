from io import BytesIO
from datetime import datetime,timezone
from fastapi import APIRouter,Depends,HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle
from reportlab.lib import colors
from app.database import get_db
from app.api import get_org
from app.models import ScanJob,Asset,Finding

router=APIRouter(prefix="/api/reports",tags=["reports"])

@router.get("/scan/{scan_id}.json")
def scan_json(scan_id:str,db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    job=db.query(ScanJob).filter(ScanJob.id==scan_id,ScanJob.org_id==org_id).first()
    if not job: raise HTTPException(404,"Scan not found.")
    asset=db.query(Asset).filter(Asset.id==job.asset_id,Asset.org_id==org_id).first()
    findings=db.query(Finding).filter(Finding.scan_id==job.id,Finding.org_id==org_id).order_by(Finding.risk_score.desc()).all()
    return {"report_type":"vulnerability_assessment","scan_id":job.id,"asset":asset.hostname if asset else None,
        "status":job.status,"created_at":job.created_at,"finished_at":job.finished_at,
        "findings":[{"id":f.id,"title":f.title,"severity":f.severity,"risk_score":f.risk_score,
            "confidence":f.confidence,"description":f.description,"evidence":f.evidence,
            "recommendation":f.recommendation} for f in findings]}

@router.get("/scan/{scan_id}.pdf")
def scan_pdf(scan_id:str,db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    job=db.query(ScanJob).filter(ScanJob.id==scan_id,ScanJob.org_id==org_id).first()
    if not job: raise HTTPException(404,"Scan not found.")
    asset=db.query(Asset).filter(Asset.id==job.asset_id,Asset.org_id==org_id).first()
    findings=db.query(Finding).filter(Finding.scan_id==job.id,Finding.org_id==org_id).order_by(Finding.risk_score.desc()).all()
    buff=BytesIO(); doc=SimpleDocTemplate(buff,pagesize=A4,rightMargin=42,leftMargin=42,topMargin=42,bottomMargin=42)
    styles=getSampleStyleSheet(); story=[]
    story.append(Paragraph("CYBERSOFT SHIELD",styles["Title"]))
    story.append(Paragraph("Vulnerability Assessment Report",styles["Heading1"]))
    story.append(Paragraph(f"Asset: {asset.hostname if asset else 'Unknown'}",styles["Normal"]))
    story.append(Paragraph(f"Scan ID: {job.id}",styles["Normal"]))
    story.append(Paragraph(f"Status: {job.status} · Profile: {job.profile}",styles["Normal"]))
    story.append(Paragraph(f"Generated: {datetime.now(timezone.utc).isoformat()}",styles["Normal"]))
    story.append(Spacer(1,18))
    story.append(Paragraph(f"Findings: {len(findings)}",styles["Heading2"]))
    if findings:
        data=[["Finding","Severity","Risk","Confidence"]]
        data += [[f.title,f.severity,str(f.risk_score),f.confidence] for f in findings]
        table=Table(data,repeatRows=1,colWidths=[250,75,45,80])
        table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#13243a")),
            ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.grey),
            ("VALIGN",(0,0),(-1,-1),"TOP"),("FONTSIZE",(0,0),(-1,-1),8),("PADDING",(0,0),(-1,-1),6)]))
        story.append(table)
        for f in findings:
            story += [Spacer(1,12),Paragraph(f.title,styles["Heading3"]),
                Paragraph(f"Severity: {f.severity} | Risk heuristic: {f.risk_score}/100 | Confidence: {f.confidence}",styles["Normal"]),
                Paragraph(f.description,styles["BodyText"]),
                Paragraph("Recommendation: "+f.recommendation,styles["BodyText"])]
    else:
        story.append(Paragraph("No findings were recorded for this assessment.",styles["BodyText"]))
    story += [Spacer(1,18),Paragraph("Methodology limitation: risk scores are contextual prioritization heuristics, not CVSS scores. Findings are limited to checks actually performed and evidence recorded.",styles["Italic"])]
    doc.build(story); buff.seek(0)
    return StreamingResponse(buff,media_type="application/pdf",
        headers={"Content-Disposition":f'attachment; filename="Cybersoft-Shield-{scan_id}.pdf"'})
