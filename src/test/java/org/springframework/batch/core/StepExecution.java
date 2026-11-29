package org.springframework.batch.core;

/** Stand-in for Spring Batch's class of the same name, so the fixture dump looks like a batch job's. */
public class StepExecution {
    private final String stepName;
    private final JobExecution jobExecution;
    public StepExecution(String stepName, JobExecution jobExecution) { this.stepName = stepName; this.jobExecution = jobExecution; }
    @Override public String toString() { return stepName + "/" + jobExecution; }
}
